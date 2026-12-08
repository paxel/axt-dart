import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:axt_protocol/axt_protocol.dart';
import 'package:axt_protocol/src/envelope.dart'
    show Envelope, Kind, axtSchema, decodeBody, decodeMessage, maxMessageBytes;
import 'package:axt_protocol/src/local_connection.dart';
import 'package:axt_protocol/src/node.dart' show codeLocal;
import 'package:test/test.dart';

import 'key_fixtures.dart';
import 'node_test.dart' show MemoryStore, manifest, memo;

/// One app with its own data, as the handlers see it.
final class App {
  App(this.node, this.store);

  final AxtNode node;
  final MemoryStore store;
  final Map<String, Map<String, Object?>?> data = {};
  final List<RecordChange> changes = [];
  Object? failWith;
  String? failFor;

  RecordHandlers get handlers => (
    onRecord: (change) async {
      if (failWith case final error?) {
        if (failFor == null) throw error;
        if (failFor == change.id) {
          // Slow to fail, so that other messages arrive meanwhile.
          await Future<void>.delayed(const Duration(milliseconds: 300));
          throw error;
        }
      }
      changes.add(change);
      data[change.id] = change.value;
    },
    currentValue: (sender, id) async => data[id],
  );
}

final loopback = InternetAddress.loopbackIPv4;

void main() {
  group('join', joinTests);
  group('removal', removalTests);
  late TestKey a, b;
  setUpAll(() async {
    a = await TestKey.named('connection a');
    b = await TestKey.named('connection b');
  });

  Future<App> app(TestKey key, String name) async {
    final store = MemoryStore();
    return App(
      await AxtNode.open(
        store: store,
        signingSeed: key.seed,
        manifest: manifest(name),
        readers: [memo],
      ),
      store,
    );
  }

  /// A connected pair: [sender] connects to [receiver], both accept the
  /// other's key, and the events of each are in a queue.
  Future<
    (
      AxtConnection,
      StreamIterator<ConnectionEvent>,
      AxtConnection,
      StreamIterator<ConnectionEvent>,
      AxtListener,
    )
  >
  pair(App sender, App receiver) async {
    final listener = await receiver.node.listen(handlers: receiver.handlers);
    final accepted = listener.connections.first;
    final near = await sender.node.connect(
      addresses: [loopback],
      port: listener.port,
      handlers: sender.handlers,
      expectedKey: receiver.node.publicKey,
    );
    final far = await accepted;
    final nearEvents = StreamIterator(near.events);
    final farEvents = StreamIterator(far.events);
    for (final (connection, events) in [(near, nearEvents), (far, farEvents)]) {
      expect(await events.moveNext(), isTrue);
      final connected = events.current as PeerConnected;
      if (connected.firstContact) await connection.acceptPeer();
    }
    return (near, nearEvents, far, farEvents, listener);
  }

  Future<T> next<T extends ConnectionEvent>(
    StreamIterator<ConnectionEvent> events,
  ) async {
    while (await events.moveNext().timeout(const Duration(seconds: 20))) {
      if (events.current is T) return events.current as T;
    }
    throw StateError('no $T before the end');
  }

  test('an offer, its answer, a record and its acknowledgement', () async {
    final sender = await app(a, 'Sender');
    final receiver = await app(b, 'Receiver');
    final (near, nearEvents, far, farEvents, listener) = await pair(
      sender,
      receiver,
    );

    expect((await next<ManifestReceived>(nearEvents)).appName, 'Receiver');
    final offerId = await near.offer([(type: memo, count: 1)]);
    final waiting = await next<OfferWaiting>(farEvents);
    expect(waiting.offerId, offerId);
    expect(waiting.types.single.type.name, 'org.example.Memo');
    expect(waiting.types.single.count, 1);
    await far.answerOffer(offerId, {'org.example.Memo'});
    final answered = await next<OfferAnswered>(nearEvents);
    expect(answered.accepted, ['org.example.Memo']);

    final id = newRecordId();
    await near.send([
      OutgoingRecord(id, memo, {'text': 'vet', 'note': ''}),
    ]);
    final acks = await next<RecordsAcknowledged>(nearEvents);
    expect(acks.records.single.id, id);
    expect(acks.records.single.outcome, Outcome.applied);
    expect(receiver.changes.single.value, {'text': 'vet', 'note': ''});
    expect(receiver.changes.single.sender, a.hex);
    expect(receiver.changes.single.kind, RecordChangeKind.changed);

    // The same record in a file is one the receiver has.
    final file = await sender.node.writeFile([
      OutgoingRecord(id, memo, {'text': 'vet', 'note': ''}),
    ], receiver: b.public);
    final result = await receiver.node.apply(
      await receiver.node.inspect(file),
      acceptSender: false,
      onRecord: receiver.handlers.onRecord,
      currentValue: receiver.handlers.currentValue,
    );
    expect(result.records.single.result, 'DUPLICATE');

    await near.close();
    expect(await next<ConnectionEnded>(farEvents), isA<ConnectionEnded>());
    await listener.close();
  });

  test(
    'a record the app cannot take is neither kept nor acknowledged',
    () async {
      final sender = await app(a, 'Sender');
      final receiver = await app(b, 'Receiver');
      final (near, nearEvents, far, farEvents, listener) = await pair(
        sender,
        receiver,
      );
      await next<ManifestReceived>(nearEvents);
      final offerId = await near.offer([(type: memo, count: 1)]);
      await next<OfferWaiting>(farEvents);
      await far.answerOffer(offerId, {'org.example.Memo'});
      await next<OfferAnswered>(nearEvents);

      receiver.failWith = StateError('the disk is full');
      final records = Map.of(receiver.store.data)
        ..removeWhere((k, _) => !k.startsWith('record/'));
      await near.send([
        OutgoingRecord(newRecordId(), memo, {'text': 'vet', 'note': ''}),
      ]);
      final ended = await next<ConnectionEnded>(farEvents);
      expect(ended.reason, contains('the disk is full'));
      expect(
        receiver.store.data.keys.where((k) => k.startsWith('record/')),
        records.keys,
      );
      // The sender sees the end, and no acknowledgement before it.
      while (await nearEvents.moveNext()) {
        expect(nearEvents.current, isNot(isA<RecordsAcknowledged>()));
      }
      await listener.close();
    },
  );

  test(
    'nothing of a first contact is processed before its key is accepted',
    () async {
      final sender = await app(a, 'Sender');
      final receiver = await app(b, 'Receiver');
      final listener = await receiver.node.listen(handlers: receiver.handlers);
      final accepted = listener.connections.first;
      final near = await sender.node.connect(
        addresses: [loopback],
        port: listener.port,
        handlers: sender.handlers,
      );
      final far = await accepted;
      final nearEvents = StreamIterator(near.events);
      final farEvents = StreamIterator(far.events);
      expect((await next<PeerConnected>(farEvents)).firstContact, isTrue);
      // The name of the other app is shown before the user decides.
      expect((await next<ManifestReceived>(farEvents)).appName, 'Sender');
      expect((await next<PeerConnected>(nearEvents)).firstContact, isTrue);
      await near.acceptPeer();
      await next<ManifestReceived>(nearEvents);
      await expectLater(far.offer([(type: memo, count: 1)]), throwsStateError);
      final offerId = await near.offer([(type: memo, count: 1)]);
      // The offer waits with the receiver until its user accepts the key.
      await far.acceptPeer();
      final afterAccept = <ConnectionEvent>[];
      while (await farEvents.moveNext()) {
        afterAccept.add(farEvents.current);
        if (farEvents.current is OfferWaiting) break;
      }
      expect((afterAccept.last as OfferWaiting).offerId, offerId);
      // The name was told once, before the user decided.
      expect(afterAccept.whereType<ManifestReceived>(), isEmpty);
      await far.close();
      await next<ConnectionEnded>(nearEvents);
      await listener.close();
    },
  );

  test('the types the app decides on its own are answered at once', () async {
    final sender = await app(a, 'Sender');
    final receiver = await app(b, 'Receiver');
    final (near, nearEvents, far, farEvents, listener) = await pair(
      sender,
      receiver,
    );
    await next<ManifestReceived>(nearEvents);
    final note = TypeDescription.fromJson({
      'name': 'note',
      'doc': 'A note.',
      'texts': <String, Object?>{},
      'kind': {
        'axt.ObjectField': {
          'name': 'org.example.Note',
          'version': 1,
          'fields': [
            {
              'name': 'text',
              'doc': 'The text.',
              'texts': <String, Object?>{},
              'required': true,
              'kind': {'axt.StringField': <String, Object?>{}},
            },
          ],
        },
      },
    });
    final offerId = await near.offer([
      (type: memo, count: 1),
      (type: note, count: 2),
    ]);
    final first = await next<OfferAnswered>(nearEvents);
    expect(first.offerId, offerId);
    expect(first.accepted, isEmpty);
    expect(first.declined, {'org.example.Note': 'DOES_NOT_FIT'});
    final waiting = await next<OfferWaiting>(farEvents);
    expect([for (final t in waiting.types) t.type.name], ['org.example.Memo']);
    await far.answerOffer(offerId, {'org.example.Memo'});
    final second = await next<OfferAnswered>(nearEvents);
    expect(second.accepted, ['org.example.Memo']);
    expect(second.declined, isEmpty);
    await near.close();
    await listener.close();
  });

  test('two connections at once keep their transactions apart', () async {
    final receiver = await app(b, 'Receiver');
    final first = await app(a, 'First');
    final second = await app(await TestKey.named('connection c'), 'Second');
    final (near1, events1, far1, farEvents1, listener1) = await pair(
      first,
      receiver,
    );
    final (near2, events2, far2, farEvents2, listener2) = await pair(
      second,
      receiver,
    );
    for (final (near, events, far, farEvents) in [
      (near1, events1, far1, farEvents1),
      (near2, events2, far2, farEvents2),
    ]) {
      await next<ManifestReceived>(events);
      final offerId = await near.offer([(type: memo, count: 1)]);
      await next<OfferWaiting>(farEvents);
      await far.answerOffer(offerId, {'org.example.Memo'});
      await next<OfferAnswered>(events);
    }
    final failing = newRecordId();
    final kept = newRecordId();
    receiver
      ..failWith = StateError('the disk is full')
      ..failFor = failing;
    await Future.wait([
      near1.send([
        OutgoingRecord(failing, memo, {'text': 'one', 'note': ''}),
      ]),
      near2.send([
        OutgoingRecord(kept, memo, {'text': 'two', 'note': ''}),
      ]),
    ]);
    final acks = await next<RecordsAcknowledged>(events2);
    expect(acks.records.single.id, kept);
    await next<ConnectionEnded>(farEvents1);
    expect(receiver.data.keys, [kept]);
    expect(
      receiver.store.data.keys.where((k) => k.startsWith('record/')),
      hasLength(1),
    );
    await near2.close();
    await listener1.close();
    await listener2.close();
  });

  test('a record sent again with a new value is updated', () async {
    final sender = await app(a, 'Sender');
    final receiver = await app(b, 'Receiver');
    final (near, nearEvents, far, farEvents, listener) = await pair(
      sender,
      receiver,
    );
    await next<ManifestReceived>(nearEvents);
    final offerId = await near.offer([(type: memo, count: 1)]);
    await next<OfferWaiting>(farEvents);
    await far.answerOffer(offerId, {'org.example.Memo'});
    await next<OfferAnswered>(nearEvents);
    final id = newRecordId();
    for (final text in ['one', 'two']) {
      await near.send([
        OutgoingRecord(id, memo, {'text': text, 'note': ''}),
      ]);
      await next<RecordsAcknowledged>(nearEvents);
    }
    expect(receiver.changes, hasLength(2));
    expect(receiver.data[id], {'text': 'two', 'note': ''});
    await near.close();
    await listener.close();
  });

  test('a record of a type without an accepted offer is not sent', () async {
    final sender = await app(a, 'Sender');
    final receiver = await app(b, 'Receiver');
    final (near, nearEvents, far, farEvents, listener) = await pair(
      sender,
      receiver,
    );
    await next<ManifestReceived>(nearEvents);
    final offerId = await near.offer([(type: memo, count: 1)]);
    await next<OfferWaiting>(farEvents);
    await far.answerOffer(offerId, const {});
    final answered = await next<OfferAnswered>(nearEvents);
    expect(answered.declined, {'org.example.Memo': 'NOT_WANTED'});
    await expectLater(
      near.send([
        OutgoingRecord(newRecordId(), memo, {'text': 'x', 'note': ''}),
      ]),
      throwsStateError,
    );
    await expectLater(
      near.send([OutgoingRecord.deleted(newRecordId())]),
      throwsStateError,
    );
    await near.close();
    await expectLater(near.send(const []), throwsStateError);
    await listener.close();
  });

  test('a listener refuses a loopback address, and its code holds '
      'none', () async {
    final node = (await app(a, 'Listener')).node;
    for (final address in [
      InternetAddress.loopbackIPv4,
      InternetAddress.loopbackIPv6,
      InternetAddress('127.0.0.2'),
    ]) {
      await expectLater(
        node.listen(handlers: (await app(b, 'x')).handlers, address: address),
        throwsA(
          isA<ArgumentError>().having(
            (e) => e.message,
            'message',
            contains('listenSamePhone'),
          ),
        ),
      );
    }
    final listener = await node.listen(handlers: (await app(b, 'x')).handlers);
    expect(listener.code.samePhone, isFalse);
    await listener.close();
  });

  test('an app listens for another app on the same phone', () async {
    final listening = await app(a, 'Listening');
    final other = await app(b, 'Other');
    final listener = await listening.node.listenSamePhone(
      handlers: listening.handlers,
    );
    final code = await QrPayload.parse(await listener.code.text());
    expect(code.samePhone, isTrue);
    expect(code.join, isFalse);
    expect(code.relay, isNull);
    expect(code.signingKey, listening.node.publicKey);
    expect(code.local!.port, listener.port);
    expect(code.local!.addresses.first, loopback.rawAddress);
    for (final address in code.local!.addresses) {
      expect(InternetAddress.fromRawAddress(address).isLoopback, isTrue);
    }
    final accepted = listener.connections.first;
    final near = await other.node.connect(
      addresses: [
        for (final address in code.local!.addresses)
          InternetAddress.fromRawAddress(address),
      ],
      port: code.local!.port,
      handlers: other.handlers,
      expectedKey: code.signingKey,
    );
    final far = await accepted;
    for (final connection in [near, far]) {
      final connected = await connection.events.first as PeerConnected;
      expect(connected.firstContact, isTrue);
    }
    await near.close();
    await far.close();
    await listener.close();
  });

  test('a same-phone text connects to its loopback addresses only', () async {
    final listening = await app(a, 'Listening');
    final other = await app(b, 'Other');
    final listener = await listening.node.listenSamePhone(
      handlers: listening.handlers,
    );
    final network = [
      for (final i in await NetworkInterface.list(
        type: InternetAddressType.IPv4,
      ))
        ...i.addresses.where((a) => !a.isLoopback),
    ];
    // Another key listens on the network address at the same port: a
    // connection there would fail the HELLO of the text's key.
    final impostor = network.isEmpty
        ? null
        : await LocalListener.bind(
            address: network.first,
            port: listener.port,
            seed: (await TestKey.named('connection c')).seed,
          );
    final code = QrPayload(
      signingKey: listening.node.publicKey,
      local: QrLocal([
        if (network.isNotEmpty) network.first.rawAddress,
        loopback.rawAddress,
      ], listener.port),
    );
    expect(code.samePhone, isTrue);
    final accepted = listener.connections.first;
    final near = await other.node.connectToCode(code, handlers: other.handlers);
    final far = await accepted;
    final connected = await near.events.first as PeerConnected;
    expect(connected.key, listening.node.publicKey);
    expect(connected.firstContact, isTrue);
    await near.close();
    await far.close();
    await listener.close();
    await impostor?.close();
  });

  test('a same-phone text never joins', () async {
    final other = await app(b, 'Other');
    final code = QrPayload(
      signingKey: a.public,
      local: QrLocal([loopback.rawAddress], 51734),
      join: true,
    );
    expect(code.samePhone, isTrue);
    for (final join in [false, true]) {
      await expectLater(
        other.node.connectToCode(code, handlers: other.handlers, join: join),
        throwsA(
          isA<ArgumentError>().having(
            (e) => e.message,
            'message',
            contains('scanned in person'),
          ),
        ),
      );
    }
  });

  test('a listener on one network address names it in its code', () async {
    final network = [
      for (final i in await NetworkInterface.list(
        type: InternetAddressType.IPv4,
      ))
        ...i.addresses.where((a) => !a.isLoopback),
    ];
    if (network.isEmpty) {
      markTestSkipped('no network address here');
      return;
    }
    final node = (await app(a, 'Listener')).node;
    final listener = await node.listen(
      handlers: (await app(b, 'x')).handlers,
      address: network.first,
    );
    expect(listener.code.local!.addresses, [network.first.rawAddress]);
    expect(listener.code.samePhone, isFalse);
    await listener.close();
  });

  test('a code without a network address has no local', () {
    expect(codeLocal([], 4711), isNull);
    expect(codeLocal([loopback, InternetAddress.loopbackIPv6], 4711), isNull);
    final local = codeLocal([
      InternetAddress('192.168.1.20'),
      loopback,
      InternetAddress('10.0.0.1'),
      InternetAddress('10.0.0.2'),
      InternetAddress('10.0.0.3'),
      InternetAddress('10.0.0.4'),
    ], 4711)!;
    expect(local.port, 4711);
    expect(local.addresses, [
      [192, 168, 1, 20],
      [10, 0, 0, 1],
      [10, 0, 0, 2],
      [10, 0, 0, 3],
    ]);
  });

  test('a listener advertises itself, and gives up its port when it '
      'cannot', () async {
    final node = (await app(a, 'Listener')).node;
    final discovery = _Discovery();
    final listener = await node.listen(
      handlers: (await app(b, 'x')).handlers,
      discovery: discovery,
      instance: 'Kitchen',
    );
    expect(discovery.advertised, [('Kitchen', listener.port)]);
    expect(listener.code.local!.addresses, isNotEmpty);
    await listener.close();
    expect(discovery.stopped, 1);
    discovery.fail = true;
    await expectLater(
      node.listen(
        handlers: (await app(b, 'x')).handlers,
        discovery: discovery,
        instance: 'Kitchen',
      ),
      throwsA(isA<SocketException>()),
    );
  });

  test('a code without a local address cannot be connected to', () async {
    final node = (await app(a, 'Near')).node;
    await expectLater(
      node.connectToCode(
        QrPayload(signingKey: b.public),
        handlers: (await app(b, 'x')).handlers,
      ),
      throwsArgumentError,
    );
  });
}

/// A discovery that records what it advertises, or fails to.
final class _Discovery implements AxtDiscovery {
  final List<(String, int)> advertised = [];
  int stopped = 0;
  bool fail = false;

  @override
  Future<Advertising> advertise({
    required String instance,
    required int port,
  }) async {
    if (fail) throw const SocketException('no network');
    advertised.add((instance, port));
    return _Advertising(this);
  }

  @override
  Stream<FoundApp> browse() => const Stream.empty();
}

final class _Advertising implements Advertising {
  _Advertising(this.discovery);

  final _Discovery discovery;

  @override
  Future<void> stop() async => discovery.stopped++;
}

void joinTests() {
  late TestKey a, b, c;
  setUpAll(() async {
    a = await TestKey.named('join member');
    b = await TestKey.named('join new device');
    c = await TestKey.named('join other app');
  });

  Future<App> app(TestKey key, String name) async {
    final store = MemoryStore();
    return App(
      await AxtNode.open(
        store: store,
        signingSeed: key.seed,
        manifest: manifest(name),
        readers: [memo],
      ),
      store,
    );
  }

  Future<T> next<T extends ConnectionEvent>(
    StreamIterator<ConnectionEvent> events,
  ) async {
    while (await events.moveNext().timeout(const Duration(seconds: 20))) {
      if (events.current is T) return events.current as T;
    }
    throw StateError('no $T before the end');
  }

  /// [member] shows a join code, [device] scans it.
  Future<
    (
      AxtConnection,
      StreamIterator<ConnectionEvent>,
      AxtConnection,
      StreamIterator<ConnectionEvent>,
      AxtListener,
    )
  >
  scan(App member, App device) async {
    final listener = await member.node.listen(
      handlers: member.handlers,
      join: true,
    );
    expect(listener.code.join, isTrue);
    final code = await QrPayload.parse(await listener.code.text());
    final accepted = listener.connections.first;
    final near = await device.node.connectToCode(
      code,
      handlers: device.handlers,
      join: true,
    );
    final far = await accepted;
    return (
      near,
      StreamIterator(near.events),
      far,
      StreamIterator(far.events),
      listener,
    );
  }

  test('a new device joins the set of the code it scanned', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    final (near, nearEvents, far, farEvents, listener) = await scan(
      member,
      device,
    );
    final request = await next<JoinRequested>(farEvents);
    expect(request.key, b.public);
    expect(request.shortFingerprint, device.node.shortFingerprintOfOwnKey);
    await far.acceptJoin();
    await next<Joined>(nearEvents);
    // The connection goes on between two devices of the set.
    expect((await next<ManifestReceived>(nearEvents)).appName, 'Notes');
    expect((await next<ManifestReceived>(farEvents)).appName, 'Notes');
    await listener.close();

    // The device's chain makes another app take both keys for one sender.
    final other = await app(c, 'Other');
    final otherListener = await other.node.listen(handlers: other.handlers);
    final incoming = StreamIterator(otherListener.connections);
    Future<AxtConnection> nextConnection() async {
      await incoming.moveNext();
      return incoming.current;
    }

    var accepted = nextConnection();
    final fromDevice = await device.node.connect(
      addresses: [loopback],
      port: otherListener.port,
      handlers: device.handlers,
    );
    var at = StreamIterator((await accepted).events);
    expect((await next<PeerConnected>(at)).firstContact, isTrue);
    final otherSide = at;
    await (await accepted).acceptPeer();
    await next<ManifestReceived>(otherSide);
    await fromDevice.close();
    await next<ConnectionEnded>(otherSide);

    accepted = nextConnection();
    final fromMember = await member.node.connect(
      addresses: [loopback],
      port: otherListener.port,
      handlers: member.handlers,
    );
    at = StreamIterator((await accepted).events);
    expect((await next<PeerConnected>(at)).firstContact, isFalse);
    await fromMember.close();
    await otherListener.close();
  });

  test('the files of a device of a set begin with its chain', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    final (_, nearEvents, far, farEvents, listener) = await scan(
      member,
      device,
    );
    await next<JoinRequested>(farEvents);
    await far.acceptJoin();
    await next<Joined>(nearEvents);
    await listener.close();

    final other = await app(c, 'Other');
    final fromDevice = await other.node.inspect(
      await device.node.writeFile(const [], receiver: c.public),
    );
    expect(fromDevice.file.chain, hasLength(1));
    await other.node.apply(
      fromDevice,
      acceptSender: true,
      onRecord: other.handlers.onRecord,
      currentValue: other.handlers.currentValue,
    );
    final fromMember = await other.node.inspect(
      await member.node.writeFile(const [], receiver: c.public),
    );
    expect(fromMember.firstContact, isFalse);
  });

  test('another app that knows the member takes the new device', () async {
    final member = await app(a, 'Notes');
    final other = await app(c, 'Other');
    final otherListener = await other.node.listen(handlers: other.handlers);
    final incoming = StreamIterator(otherListener.connections);
    Future<StreamIterator<ConnectionEvent>> meet(App app) async {
      final connecting = app.node.connect(
        addresses: [loopback],
        port: otherListener.port,
        handlers: app.handlers,
      );
      await incoming.moveNext();
      final connection = incoming.current;
      final events = StreamIterator(connection.events);
      final connected = await next<PeerConnected>(events);
      if (connected.firstContact) await connection.acceptPeer();
      await next<ManifestReceived>(events);
      await (await connecting).close();
      await next<ConnectionEnded>(events);
      return events;
    }

    await meet(member);
    final device = await app(b, 'Notes');
    final (_, nearEvents, far, farEvents, listener) = await scan(
      member,
      device,
    );
    await next<JoinRequested>(farEvents);
    await far.acceptJoin();
    await next<Joined>(nearEvents);
    await listener.close();

    // The device's chain places its key before the other app decides.
    final connecting = device.node.connect(
      addresses: [loopback],
      port: otherListener.port,
      handlers: device.handlers,
    );
    await incoming.moveNext();
    final events = StreamIterator(incoming.current.events);
    expect((await next<PeerConnected>(events)).firstContact, isFalse);
    await (await connecting).close();
    await otherListener.close();
  });

  test('a chain is taken whole, link by link backwards', () async {
    // a adds b, b adds the newest device; another app knows only the newest.
    final first = await app(a, 'Notes');
    final second = await app(b, 'Notes');
    final newest = await app(await TestKey.named('join newest'), 'Notes');
    for (final (member, device) in [(first, second), (second, newest)]) {
      final (_, nearEvents, far, farEvents, listener) = await scan(
        member,
        device,
      );
      await next<JoinRequested>(farEvents);
      await far.acceptJoin();
      await next<Joined>(nearEvents);
      await listener.close();
    }
    // The second device brings its chain to the first.
    final firstListener = await first.node.listen(handlers: first.handlers);
    final siblingIn = firstListener.connections.first;
    final sibling = await second.node.connect(
      addresses: [loopback],
      port: firstListener.port,
      handlers: second.handlers,
    );
    final atFirst = StreamIterator((await siblingIn).events);
    await next<ManifestReceived>(atFirst);
    // Records between devices of one set do not go by offers.
    await next<ManifestReceived>(StreamIterator(sibling.events));
    await expectLater(
      sibling.offer([(type: memo, count: 1)]),
      throwsA(
        isA<StateError>().having((e) => e.message, 'message', contains('set')),
      ),
    );
    await sibling.close();
    await firstListener.close();

    final other = await app(c, 'Other');
    final otherListener = await other.node.listen(handlers: other.handlers);
    final incoming = StreamIterator(otherListener.connections);
    var connecting = newest.node.connect(
      addresses: [loopback],
      port: otherListener.port,
      handlers: newest.handlers,
    );
    await incoming.moveNext();
    var events = StreamIterator(incoming.current.events);
    expect((await next<PeerConnected>(events)).firstContact, isTrue);
    await incoming.current.acceptPeer();
    await next<ManifestReceived>(events);
    await (await connecting).close();

    connecting = first.node.connect(
      addresses: [loopback],
      port: otherListener.port,
      handlers: first.handlers,
    );
    await incoming.moveNext();
    events = StreamIterator(incoming.current.events);
    expect((await next<PeerConnected>(events)).firstContact, isFalse);
    await (await connecting).close();
    await otherListener.close();
  });

  test('a declined join reaches the new device', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    final (_, nearEvents, far, farEvents, listener) = await scan(
      member,
      device,
    );
    await next<JoinRequested>(farEvents);
    await far.rejectJoin();
    expect((await next<JoinRejected>(nearEvents)).reason, contains('declined'));
    await next<ConnectionEnded>(nearEvents);
    await listener.close();
    // Nothing of the member became the device's.
    expect(device.store.data.containsKey('chain'), isFalse);
  });

  test('a join code is used only when the user asked to join', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    final listener = await member.node.listen(
      handlers: member.handlers,
      join: true,
    );
    await expectLater(
      device.node.connectToCode(listener.code, handlers: device.handlers),
      throwsArgumentError,
    );
    final plain = await member.node.listen(handlers: member.handlers);
    await expectLater(
      device.node.connectToCode(
        plain.code,
        handlers: device.handlers,
        join: true,
      ),
      throwsArgumentError,
    );
    await listener.close();
    await plain.close();
  });

  test('a device of a set does not join another set', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    final (_, nearEvents, far, farEvents, listener) = await scan(
      member,
      device,
    );
    await next<JoinRequested>(farEvents);
    await far.acceptJoin();
    await next<Joined>(nearEvents);
    await listener.close();
    final third = await app(c, 'Notes');
    final again = await third.node.listen(handlers: third.handlers, join: true);
    await expectLater(
      member.node.connectToCode(
        again.code,
        handlers: member.handlers,
        join: true,
      ),
      throwsStateError,
    );
    await again.close();
  });
}

void removalTests() {
  late TestKey a, b, c;
  setUpAll(() async {
    a = await TestKey.named('removal member');
    b = await TestKey.named('removal device');
    c = await TestKey.named('removal other app');
  });

  Future<App> app(TestKey key, String name) async {
    final store = MemoryStore();
    return App(
      await AxtNode.open(
        store: store,
        signingSeed: key.seed,
        manifest: manifest(name),
        readers: [memo],
      ),
      store,
    );
  }

  Future<void> join(App member, App device) async {
    final listener = await member.node.listen(
      handlers: member.handlers,
      join: true,
    );
    final accepted = listener.connections.first;
    final near = await device.node.connectToCode(
      listener.code,
      handlers: device.handlers,
      join: true,
    );
    final far = await accepted;
    final nearEvents = StreamIterator(near.events);
    final farEvents = StreamIterator(far.events);
    while (await farEvents.moveNext()) {
      if (farEvents.current is JoinRequested) break;
    }
    await far.acceptJoin();
    while (await nearEvents.moveNext()) {
      if (nearEvents.current is Joined) break;
    }
    await near.close();
    await listener.close();
  }

  Future<Uint8List> removalOf(TestKey device) => signedMessage(
    a,
    Kind.deviceRemove,
    AvroCodec(writer: axtSchema('axt.DeviceRemove'))
        .encodeSingleObject({'device': device.public}),
  );

  Future<Uint8List> manifestOf(TestKey key) => signedMessage(
    key,
    Kind.manifest,
    AvroCodec(writer: axtSchema('axt.Manifest'))
        .encodeSingleObject({...manifest('Notes'), 'revision': 1}),
  );

  Future<List<ConnectionEvent>> eventsUntilEnd(AxtConnection connection) =>
      connection.events.toList().timeout(const Duration(seconds: 20));

  test(
    'a removal ends every connection, and the device signs nothing more',
    () async {
      final member = await app(a, 'Notes');
      final device = await app(b, 'Notes');
      await join(member, device);
      expect(await device.node.isRemoved(), isFalse);

      // The device is connected with another app, and listens.
      final other = await app(c, 'Other');
      final otherListener = await other.node.listen(handlers: other.handlers);
      final toOther = await device.node.connect(
        addresses: [loopback],
        port: otherListener.port,
        handlers: device.handlers,
      );
      final toOtherEvents = eventsUntilEnd(toOther);
      final listen = await device.node.listen(handlers: device.handlers);
      final incoming = listen.connections.first;
      // The member sends the removal as its chain, then its manifest.
      final raw = await LocalConnection.connect(
        addresses: [loopback],
        port: listen.port,
        seed: a.seed,
      );
      await raw.events.first;
      final fromMember = eventsUntilEnd(await incoming);
      raw
        ..send(await removalOf(b))
        ..send(await manifestOf(a));

      expect(await fromMember, contains(isA<RemovedFromSet>()));
      expect(await toOtherEvents, contains(isA<RemovedFromSet>()));
      expect(await device.node.isRemoved(), isTrue);
      await expectLater(
        device.node.connect(
          addresses: [loopback],
          port: otherListener.port,
          handlers: device.handlers,
        ),
        throwsA(
          isA<AxtException>().having(
            (e) => e.code,
            'code',
            ErrorCode.deviceRejected,
          ),
        ),
      );
      await expectLater(
        device.node.writeFile(const []),
        throwsA(isA<AxtException>()),
      );
      // The listener ended with the removal.
      await expectLater(
        LocalConnection.connect(
          addresses: [loopback],
          port: listen.port,
          seed: a.seed,
        ),
        throwsA(isA<SocketException>()),
      );
      await raw.close();
      await otherListener.close();
    },
  );

  test('a message above the limit is answered with TOO_LARGE', () async {
    final receiver = await app(b, 'Notes');
    final listen = await receiver.node.listen(handlers: receiver.handlers);
    final incoming = listen.connections.first;
    final raw = await LocalConnection.connect(
      addresses: [loopback],
      port: listen.port,
      seed: c.seed,
    );
    final rawEvents = StreamIterator(raw.events);
    await rawEvents.moveNext();
    final connection = await incoming;
    raw.send(await manifestOf(c));
    final events = StreamIterator(connection.events);
    while (await events.moveNext()) {
      if (events.current is PeerConnected) break;
    }
    expect(connection.peer, c.public);
    await connection.acceptPeer();
    raw.send(Uint8List(maxMessageBytes + 1));
    Envelope? error;
    while (error == null && await rawEvents.moveNext()) {
      if (rawEvents.current case LocalMessage(:final message)) {
        final envelope = decodeMessage(message);
        if (envelope.kind == Kind.error) error = envelope;
      }
    }
    final body = decodeBody(Kind.error, error!.body) as Map<String, Object?>;
    expect(body['code'], ErrorCode.tooLarge.code);
    await raw.close();
    await listen.close();
  });

  test('a file of another device of the set can bring the removal', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    await join(member, device);
    // The member's chain holds the removal of the device.
    final chain = jsonDecode(utf8.decode(member.store.data['chain']!)) as List;
    member.store.data['chain'] = utf8.encode(
      jsonEncode([
        ...chain,
        {r'$bytes': toHex(await removalOf(b))},
      ]),
    );
    final file = await member.node.writeFile(const []);
    final result = await device.node.apply(
      await device.node.inspect(file),
      acceptSender: false,
      onRecord: device.handlers.onRecord,
      currentValue: device.handlers.currentValue,
    );
    expect(result.removedFromSet, isTrue);
    expect(await device.node.isRemoved(), isTrue);
  });

  /// A raw connection of [key] to a listener of [to], and the node's side
  /// of it.
  Future<(LocalConnection, AxtConnection, AxtListener)> rawTo(
    App to,
    TestKey key,
  ) async {
    final listen = await to.node.listen(handlers: to.handlers);
    final incoming = listen.connections.first;
    final raw = await LocalConnection.connect(
      addresses: [loopback],
      port: listen.port,
      seed: key.seed,
    );
    return (raw, await incoming, listen);
  }

  test('an ERROR of the other app is reported', () async {
    final receiver = await app(b, 'Notes');
    final (raw, connection, listen) = await rawTo(receiver, c);
    final rawEvents = StreamIterator(raw.events);
    await rawEvents.moveNext();
    final events = StreamIterator(connection.events);
    raw.send(await manifestOf(c));
    while (await events.moveNext()) {
      if (events.current is PeerConnected) break;
    }
    await connection.acceptPeer();
    raw.send(
      await signedMessage(
        c,
        Kind.error,
        AvroCodec(writer: axtSchema('axt.Error')).encodeSingleObject({
          'to': b.public,
          'code': ErrorCode.invalidMessage.code,
          'message_hash': Uint8List(32),
          'record': null,
          'fingerprint': null,
          'field': null,
          'detail': '',
        }),
      ),
    );
    while (await events.moveNext()) {
      if (events.current case ErrorReceived(:final code)) {
        expect(code, ErrorCode.invalidMessage.code);
        break;
      }
    }
    await raw.close();
    await listen.close();
  });

  test('a connection to a device removed meanwhile ends at once', () async {
    final device = await app(b, 'Notes');
    final listen = await device.node.listen(handlers: device.handlers);
    final incoming = listen.connections.first;
    device.store.data['removed'] = utf8.encode('true');
    final raw = await LocalConnection.connect(
      addresses: [loopback],
      port: listen.port,
      seed: c.seed,
    );
    final events = await eventsUntilEnd(await incoming);
    expect(events.last, isA<ConnectionEnded>());
    await raw.close();
    await listen.close();
  });

  test('a removed device of the set is closed at once', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    await join(member, device);
    final chain = jsonDecode(utf8.decode(member.store.data['chain']!)) as List;
    member.store.data['chain'] = utf8.encode(
      jsonEncode([
        ...chain,
        {r'$bytes': toHex(await removalOf(b))},
      ]),
    );
    final (raw, connection, listen) = await rawTo(member, b);
    final events = await eventsUntilEnd(connection);
    expect((events.last as ConnectionEnded).reason, contains('removed key'));
    await raw.close();
    await listen.close();
  });

  test('a connection without a MANIFEST in time is closed', () async {
    final receiver = await app(b, 'Notes');
    final (raw, connection, listen) = await rawTo(receiver, c);
    final events = await connection.events.toList().timeout(
      const Duration(seconds: 45),
    );
    expect((events.last as ConnectionEnded).reason, contains('no manifest'));
    await raw.close();
    await listen.close();
  }, timeout: const Timeout(Duration(seconds: 60)));

  /// A raw connection of [key] to a join listener of [to], opened.
  Future<
    (LocalConnection, StreamIterator<LocalEvent>, AxtConnection, AxtListener)
  >
  rawToJoin(App to, TestKey key) async {
    final listen = await to.node.listen(handlers: to.handlers, join: true);
    final incoming = listen.connections.first;
    final raw = await LocalConnection.connect(
      addresses: [loopback],
      port: listen.port,
      seed: key.seed,
    );
    final rawEvents = StreamIterator(raw.events);
    await rawEvents.moveNext();
    return (raw, rawEvents, await incoming, listen);
  }

  test('a DEVICE_JOIN whose proof does not verify is rejected', () async {
    final member = await app(a, 'Notes');
    final (raw, rawEvents, connection, listen) = await rawToJoin(member, c);
    final ended = eventsUntilEnd(connection);
    raw
      ..send(Uint8List(5))
      ..send(await deviceJoin(c, a, proof: Uint8List(64)));
    Envelope? error;
    while (error == null && await rawEvents.moveNext()) {
      if (rawEvents.current case LocalMessage(:final message)) {
        final envelope = decodeMessage(message);
        if (envelope.kind == Kind.error) error = envelope;
      }
    }
    final body = decodeBody(Kind.error, error!.body) as Map<String, Object?>;
    expect(body['code'], ErrorCode.deviceRejected.code);
    expect((await ended).last, isA<ConnectionEnded>());
    await raw.close();
    await listen.close();
  });

  test('a DEVICE_JOIN of a key of the set is answered with the chain, '
      'each time', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    await join(member, device);
    final (raw, rawEvents, connection, listen) = await rawToJoin(member, b);
    final joinMessage = await deviceJoin(b, a);
    raw.send(joinMessage);
    Future<void> chain() async {
      while (await rawEvents.moveNext()) {
        if (rawEvents.current case LocalMessage(:final message)) {
          if (decodeMessage(message).kind == Kind.deviceAdd) return;
        }
      }
    }

    await chain();
    raw.send(joinMessage);
    await chain();
    await raw.close();
    await listen.close();
  });

  test('bytes that are no message, and a DEVICE_ADD and a MANIFEST that are '
      'not valid, are passed over', () async {
    final receiver = await app(b, 'Notes');
    final (raw, connection, listen) = await rawTo(receiver, c);
    final rawEvents = StreamIterator(raw.events);
    await rawEvents.moveNext();
    final events = StreamIterator(connection.events);
    raw
      ..send(Uint8List(5))
      ..send(await signedMessage(c, Kind.deviceAdd, Uint8List(2)))
      ..send(await signedMessage(c, Kind.manifest, Uint8List(3)))
      ..send(await manifestOf(c));
    var named = false;
    while (!named && await events.moveNext()) {
      if (events.current case ManifestReceived(:final appName?)) {
        expect(appName, 'Notes');
        named = true;
      }
    }
    expect(named, isTrue);
    await raw.close();
    await listen.close();
  });

  test('a joining device takes no chain that does not add it', () async {
    final device = await app(b, 'Notes');
    // A join code never names loopback, which would make it a same-phone
    // text: the member listens on a network address.
    final network = [
      for (final i in await NetworkInterface.list(
        type: InternetAddressType.IPv4,
      ))
        ...i.addresses.where((a) => !a.isLoopback),
    ];
    if (network.isEmpty) {
      markTestSkipped('no network address here');
      return;
    }
    final member = await LocalListener.bind(
      address: network.first,
      seed: a.seed,
    );
    final accepted = member.connections.first;
    final near = await device.node.connectToCode(
      QrPayload(
        signingKey: a.public,
        local: QrLocal([network.first.rawAddress], member.port),
        join: true,
      ),
      handlers: device.handlers,
      join: true,
    );
    final ended = eventsUntilEnd(near);
    final far = await accepted;
    final farEvents = StreamIterator(far.events);
    await farEvents.moveNext();
    far
      ..send(Uint8List(5))
      ..send(await deviceAdd(a, c))
      ..send(await manifestOf(a));
    expect(await ended, contains(isA<JoinRejected>()));
    expect(await device.node.isRemoved(), isFalse);
    await far.close();
    await member.close();
  });

  test('between devices of a set, a message that is no message is passed '
      'over, and a CHANGE signed by another key ends the connection', () async {
    final member = await app(a, 'Notes');
    final device = await app(b, 'Notes');
    await join(member, device);
    final (raw, connection, listen) = await rawTo(member, b);
    final rawEvents = StreamIterator(raw.events);
    await rawEvents.moveNext();
    final ended = eventsUntilEnd(connection);
    raw
      ..send(Uint8List(5))
      ..send(await manifestOf(b))
      ..send(await signedMessage(c, Kind.change, Uint8List(0)));
    expect(
      ((await ended).last as ConnectionEnded).reason,
      contains('not the connection key'),
    );
    await raw.close();
    await listen.close();
  });

  test('a sender whose own set removes the key of the connection is closed, '
      'then and later', () async {
    final fourth = await TestKey.named('removal fourth');
    final receiver = await app(b, 'Notes');
    Future<(LocalConnection, AxtConnection, AxtListener)> opened() async {
      final (raw, connection, listen) = await rawTo(receiver, c);
      final rawEvents = StreamIterator(raw.events);
      await rawEvents.moveNext();
      return (raw, connection, listen);
    }

    final (raw, connection, listen) = await opened();
    final events = StreamIterator(connection.events);
    raw.send(await manifestOf(c));
    while (await events.moveNext()) {
      if (events.current is PeerConnected) break;
    }
    await connection.acceptPeer();
    while (await events.moveNext()) {
      if (events.current is ManifestReceived) break;
    }
    raw
      ..send(await deviceAdd(c, fourth))
      ..send(await deviceRemove(fourth, c))
      ..send(await manifestOf(c));
    var reason = '';
    while (await events.moveNext()) {
      if (events.current case ConnectionEnded(reason: final r)) reason = r;
    }
    expect(reason, contains('removed key'));
    await raw.close();
    await listen.close();

    final (again, later, listenAgain) = await opened();
    again.send(await manifestOf(c));
    final ended = await eventsUntilEnd(later);
    expect((ended.last as ConnectionEnded).reason, contains('removed key'));
    await again.close();
    await listenAgain.close();
  });

  test(
    'a repeat of an OFFER that waits for the user changes nothing',
    () async {
      // The OFFER of c to b, as c's node writes it.
      final asB = await LocalListener.bind(address: loopback, seed: b.seed);
      final acceptedAsB = asB.connections.first;
      final sender = await app(c, 'Notes');
      final near = await sender.node.connect(
        addresses: [loopback],
        port: asB.port,
        handlers: sender.handlers,
      );
      final nearEvents = StreamIterator(near.events);
      final far = await acceptedAsB;
      final farEvents = StreamIterator(far.events);
      await farEvents.moveNext();
      far.send(await manifestOf(b));
      while (await nearEvents.moveNext()) {
        if (nearEvents.current is PeerConnected) break;
      }
      await near.acceptPeer();
      await near.offer([(type: memo, count: 1)]);
      Uint8List? offer;
      while (offer == null && await farEvents.moveNext()) {
        if (farEvents.current case LocalMessage(:final message)) {
          if (decodeMessage(message).kind == Kind.offer) offer = message;
        }
      }
      await near.close();
      await far.close();
      await asB.close();

      final receiver = await app(b, 'Notes');
      final (raw, connection, listen) = await rawTo(receiver, c);
      final rawEvents = StreamIterator(raw.events);
      await rawEvents.moveNext();
      final events = StreamIterator(connection.events);
      raw.send(await manifestOf(c));
      while (await events.moveNext()) {
        if (events.current is PeerConnected) break;
      }
      await connection.acceptPeer();
      raw
        ..send(offer!)
        ..send(offer);
      final seen = <ConnectionEvent>[];
      while (await events.moveNext().timeout(
        const Duration(seconds: 2),
        onTimeout: () => false,
      )) {
        seen.add(events.current);
      }
      expect(seen.whereType<OfferWaiting>(), hasLength(1));
      expect(seen.whereType<ConnectionEnded>(), isEmpty);
      await raw.close();
      await listen.close();
    },
  );

  test(
    'a known sender whose chain at the start removes its key is closed',
    () async {
      final sender = await TestKey.named('removal fifth');
      final added = await TestKey.named('removal sixth');
      final receiver = await app(b, 'Notes');
      final (raw, connection, listen) = await rawTo(receiver, sender);
      final rawEvents = StreamIterator(raw.events);
      await rawEvents.moveNext();
      final events = StreamIterator(connection.events);
      raw.send(await manifestOf(sender));
      while (await events.moveNext()) {
        if (events.current is PeerConnected) break;
      }
      await connection.acceptPeer();
      await connection.close();
      await raw.close();
      await listen.close();

      final (again, later, listenAgain) = await rawTo(receiver, sender);
      final againEvents = StreamIterator(again.events);
      await againEvents.moveNext();
      again
        ..send(await deviceAdd(sender, added))
        ..send(await deviceRemove(added, sender))
        ..send(await manifestOf(sender));
      final ended = await eventsUntilEnd(later);
      expect((ended.last as ConnectionEnded).reason, contains('removed key'));
      await again.close();
      await listenAgain.close();
    },
  );
}
