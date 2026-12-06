import 'dart:async';
import 'dart:io';

import 'package:axt_protocol/axt_protocol.dart';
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

  RecordHandlers get handlers => (
    onRecord: (change) async {
      if (failWith case final error?) throw error;
      changes.add(change);
      data[change.id] = change.value;
    },
    currentValue: (sender, id) async => data[id],
  );
}

final loopback = InternetAddress.loopbackIPv4;

void main() {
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
    final listener = await receiver.node.listen(
      handlers: receiver.handlers,
      address: loopback,
    );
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
    while (await events.moveNext().timeout(const Duration(seconds: 10))) {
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
      final listener = await receiver.node.listen(
        handlers: receiver.handlers,
        address: loopback,
      );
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
      expect((await next<OfferWaiting>(farEvents)).offerId, offerId);
      await far.close();
      await next<ConnectionEnded>(nearEvents);
      await listener.close();
    },
  );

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
    await near.close();
    await listener.close();
  });
}
