import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:axt_protocol/axt_protocol.dart';
import 'package:axt_protocol/src/envelope.dart' show Kind, axtSchema;
import 'package:axt_protocol/src/siblings.dart' show SetDevice;
import 'package:axt_protocol/src/sync.dart'
    show FieldState, SyncState, composeRecord, orderValue;
import 'package:test/test.dart';

import 'connection_test.dart' show App, loopback;
import 'key_fixtures.dart';
import 'node_test.dart'
    show
        MemoryStore,
        manifest,
        manifestOfNotes,
        memo,
        note,
        recordTarget,
        relation;

const Duration _wait = Duration(seconds: 20);

/// org.example.Memo in version 2, with an optional mood.
final TypeDescription memoV2 = TypeDescription.fromJson({
  'name': 'memo',
  'doc': 'A memo.',
  'texts': <String, Object?>{},
  'kind': {
    'axt.ObjectField': {
      'name': 'org.example.Memo',
      'version': 2,
      'fields': [
        for (final name in ['text', 'note'])
          {
            'name': name,
            'doc': 'The $name.',
            'texts': <String, Object?>{},
            'required': true,
            'kind': {'axt.StringField': <String, Object?>{}},
          },
        {
          'name': 'mood',
          'doc': 'The mood.',
          'texts': <String, Object?>{},
          'required': false,
          'kind': {'axt.StringField': <String, Object?>{}},
        },
      ],
    },
  },
});

void main() {
  late TestKey a, b, c;
  setUpAll(() async {
    a = await TestKey.named('set sync a');
    b = await TestKey.named('set sync b');
    c = await TestKey.named('set sync other app');
  });

  Future<App> open(TestKey key, String name, [MemoryStore? store]) async {
    final kept = store ?? MemoryStore();
    return App(
      await AxtNode.open(
        store: kept,
        signingSeed: key.seed,
        manifest: manifest(name),
        readers: [memo],
      ),
      kept,
    );
  }

  /// The app of [key] opened again on the store of [app].
  Future<App> reopen(TestKey key, App app) => open(key, 'Notes', app.store);

  Future<void> until(bool Function() done) async {
    final end = DateTime.now().add(_wait);
    while (!done()) {
      if (DateTime.now().isAfter(end)) throw TimeoutException('not reached');
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
  }

  /// [device] joins the set of [member]; the join connection has ended on
  /// both sides when it returns.
  Future<void> join(
    App member,
    App device, {
    bool Function()? beforeClose,
  }) async {
    final listener = await member.node.listen(
      handlers: member.handlers,
      address: loopback,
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
    while (await farEvents.moveNext().timeout(_wait)) {
      if (farEvents.current is JoinRequested) break;
    }
    await far.acceptJoin();
    while (await nearEvents.moveNext().timeout(_wait)) {
      if (nearEvents.current is Joined) break;
    }
    if (beforeClose != null) await until(beforeClose);
    await near.close();
    while (await farEvents.moveNext().timeout(_wait)) {}
    await listener.close();
  }

  /// [from] connects to [to]; gives both ends and the events until the end
  /// of each.
  Future<
    (AxtConnection, AxtConnection, Future<List<ConnectionEvent>>, Future<void>)
  >
  connect(App from, App to) async {
    final listener = await to.node.listen(
      handlers: to.handlers,
      address: loopback,
    );
    final accepted = listener.connections.first;
    final near = await from.node.connect(
      addresses: [loopback],
      port: listener.port,
      handlers: from.handlers,
      expectedKey: to.node.publicKey,
    );
    final far = await accepted;
    final farEvents = far.events.toList().timeout(_wait);
    final nearEnded = near.events.toList().timeout(_wait);
    await listener.close();
    return (near, far, farEvents, nearEnded.then((_) {}));
  }

  /// The record message of [id] in [file], read by [reader].
  Future<({Kind kind, int version, Map<String, Object?>? value})> sent(
    App reader,
    Uint8List file,
    String id,
  ) async {
    final preview = await reader.node.inspect(file);
    final message = preview.file.records.singleWhere(
      (m) => m.envelope.record!.id == id,
    );
    return (
      kind: message.envelope.kind,
      version: message.envelope.record!.version,
      value: message.envelope.kind == Kind.data
          ? memo.decode(Uint8List.sublistView(message.envelope.body, 10))
          : null,
    );
  }

  test('a record of the set is composed from its field states, a list '
      'merged per element from its parts', () {
    final schema = Schema.parse(
      jsonEncode({
        'type': 'record',
        'name': 'org.example.T',
        'fields': [
          {'name': 'title', 'type': 'string'},
          {'name': 'note', 'type': 'string', 'default': 'none'},
          {
            'name': 'extensions',
            'type': {
              'type': 'array',
              'items': {
                'type': 'record',
                'name': 'axt.Extension',
                'fields': [
                  {'name': 'name', 'type': 'string'},
                  {'name': 'data', 'type': 'bytes'},
                ],
              },
            },
          },
        ],
      }),
    ) as RecordSchema;
    final items = AvroCodec(
      writer: (schema.fields[2].schema as ArraySchema).items,
    );
    Map<String, Object?> element(String name) => {
      'name': name,
      'data': Uint8List.fromList([1]),
    };
    FieldState part(List<int> value) =>
        FieldState(Uint8List.fromList(value), Uint8List(8), 1, Uint8List(32));
    final state = SyncState({
      'title': part(AvroCodec(writer: schema.fields[0].schema).encode('hi')),
      'extensions': part(orderValue(['c.C', 'a.A', 'x.X', 'c.C'])),
      for (final name in ['a.A', 'b.B', 'c.C', 'B.B'])
        'extensions/$name': part([2, ...items.encode(element(name))]),
      'extensions/d.D': part([0]),
    });
    expect(composeRecord(state, schema, (_) => schema), {
      'title': 'hi',
      'note': 'none',
      'extensions': [
        element('c.C'),
        element('a.A'),
        element('B.B'),
        element('b.B'),
      ],
    });
  });

  test('a field state that cannot be read gives the default, and elements '
      'outside the order follow by code points', () {
    final schema = Schema.parse(
      jsonEncode({
        'type': 'record',
        'name': 'org.example.T',
        'fields': [
          {'name': 'note', 'type': 'string', 'default': 'none'},
          {
            'name': 'extensions',
            'type': {
              'type': 'array',
              'items': {
                'type': 'record',
                'name': 'axt.Extension',
                'fields': [
                  {'name': 'name', 'type': 'string'},
                  {'name': 'data', 'type': 'bytes'},
                ],
              },
            },
          },
        ],
      }),
    ) as RecordSchema;
    final items = AvroCodec(
      writer: (schema.fields[1].schema as ArraySchema).items,
    );
    Map<String, Object?> element(String name) => {
      'name': name,
      'data': Uint8List.fromList([1]),
    };
    FieldState part(List<int> value) =>
        FieldState(Uint8List.fromList(value), Uint8List(8), 1, Uint8List(32));
    final state = SyncState({
      // A string whose length runs past its bytes.
      'note': part([40, 0x41]),
      'extensions': part(orderValue(const [])),
      for (final name in ['b.Bx', 'b.B'])
        'extensions/$name': part([2, ...items.encode(element(name))]),
    });
    expect(composeRecord(state, schema, (_) => schema), {
      'note': 'none',
      'extensions': [element('b.B'), element('b.Bx')],
    });
  });

  test('a record created on one device reaches the other after both reopen '
      'and connect', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    await join(first, second);
    final id = newRecordId();
    await first.node.create(id, memo, {'text': 'one', 'note': ''});

    final a2 = await reopen(a, first);
    final b2 = await reopen(b, second);
    final (near, _, _, _) = await connect(a2, b2);
    await until(() => b2.data.containsKey(id));
    final change = b2.changes.single;
    expect(change.id, id);
    expect(change.type, 'org.example.Memo');
    expect(change.kind, RecordChangeKind.changed);
    expect(change.outcome, Outcome.applied);
    expect(change.sender, toHex(b.public));
    expect(change.value, {'text': 'one', 'note': ''});
    // Another device of the set gets no DATA.
    await expectLater(
      near.send([
        OutgoingRecord(id, memo, const {'text': '', 'note': ''}),
      ]),
      throwsStateError,
    );
    await near.close();
  });

  test('a record of a lone device reaches a device that joins its set, in '
      'the join connection', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final id = newRecordId();
    await first.node.create(id, memo, {'text': 'one', 'note': ''});
    await join(first, second, beforeClose: () => second.data.containsKey(id));
    expect(second.data[id], {'text': 'one', 'note': ''});

    // A later connection brings nothing twice.
    final (near, _, _, ended) = await connect(first, second);
    await Future<void>.delayed(const Duration(milliseconds: 500));
    await near.close();
    await ended;
    expect(second.changes, hasLength(1));
  });

  test('two devices change different fields apart, and both hold both '
      'changes', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    await join(first, second);
    final id = newRecordId();
    await first.node.create(id, memo, {'text': 'one', 'note': ''});
    var (near, _, _, ended) = await connect(first, second);
    await until(() => second.data.containsKey(id));
    await near.close();
    await ended;

    await first.node.change(id, {'text': 'two', 'note': ''});
    await second.node.change(id, {'text': 'one', 'note': 'b'});
    (near, _, _, ended) = await connect(second, first);
    const both = {'text': 'two', 'note': 'b'};
    await until(() => first.data[id]?['note'] == 'b');
    await until(() => second.data[id]?['text'] == 'two');
    expect(first.data[id], both);
    expect(second.data[id], both);
    await near.close();
  });

  test(
    'a record the app fails on is not acknowledged and comes again',
    () async {
      final first = await open(a, 'Notes');
      final second = await open(b, 'Notes');
      await join(first, second);
      final id = newRecordId();
      await first.node.create(id, memo, {'text': 'one', 'note': ''});
      second.failWith = StateError('the app fails');

      var (_, _, farEvents, ended) = await connect(first, second);
      final events = await farEvents;
      expect(
        (events.last as ConnectionEnded).reason,
        contains('could not be processed'),
      );
      await ended;
      expect(second.changes, isEmpty);
      // Nothing of the record stayed in the store of the device.
      expect(utf8.decode(second.store.data['set'] ?? []), isNot(contains(id)));

      second.failWith = null;
      final (near, _, _, _) = await connect(first, second);
      await until(() => second.data.containsKey(id));
      expect(second.data[id], {'text': 'one', 'note': ''});
      await near.close();
    },
  );

  test('files of two devices of the set carry one value, each under its own '
      'state stamp', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    final id = newRecordId();
    final value = {'text': 'one', 'note': 'n'};
    await first.node.create(id, memo, value);
    final (near, _, _, ended) = await connect(first, second);
    await until(() => second.data.containsKey(id));
    await near.close();
    await ended;

    final fromA = await first.node.writeFile([
      OutgoingRecord(id, memo, value),
    ], receiver: c.public);
    final fromB = await second.node.writeFile([
      OutgoingRecord(id, memo, second.data[id]!),
    ], receiver: c.public);
    final ofA = await sent(other, fromA, id);
    final ofB = await sent(other, fromB, id);
    expect(ofA.kind, Kind.data);
    expect(ofB.kind, Kind.data);
    expect(ofA.value, value);
    expect(ofB.value, value);
    // The second device took a state stamp of its own when it merged the
    // record (sync.md, sections 3.3 and 5.1): a receiver applies the higher
    // version and takes the other for stale.
    expect(ofB.version, greaterThan(ofA.version));
    final applied = await other.node.apply(
      await other.node.inspect(fromB),
      acceptSender: true,
      onRecord: other.handlers.onRecord,
      currentValue: other.handlers.currentValue,
    );
    expect(applied.records.single.result, 'APPLIED');
    final late = await other.node.apply(
      await other.node.inspect(fromA),
      acceptSender: true,
      onRecord: other.handlers.onRecord,
      currentValue: other.handlers.currentValue,
    );
    expect(late.records.single.result, 'STALE');
    expect(other.data[id], value);
  });

  test('a record of the set shared again after a withdrawal is taken '
      'again', () async {
    final app = await open(a, 'Notes');
    final other = await open(c, 'Other');
    final id = newRecordId();
    final value = {'text': 'one', 'note': 'n'};
    await app.node.create(id, memo, value);
    Future<void> file(List<OutgoingRecord> shared) async => other.node.apply(
      await other.node.inspect(
        await app.node.writeFile(shared, receiver: c.public),
      ),
      acceptSender: true,
      onRecord: other.handlers.onRecord,
      currentValue: other.handlers.currentValue,
    );
    await file([OutgoingRecord(id, memo, value)]);
    expect(other.data[id], value);
    await file(const []);
    expect(other.data[id], isNull);
    await file([OutgoingRecord(id, memo, value)]);
    expect(other.data[id], value);
  });

  test('a lone device keeps its changes through a reopen, and a change '
      'that changes nothing takes no stamp', () async {
    var app = await open(a, 'Notes');
    final other = await open(c, 'Other');
    final id = newRecordId();
    await app.node.create(id, memo, {'text': 'one', 'note': 'n'});

    Future<SetDevice> device() =>
        SetDevice.fromSnapshot(a.seed, app.store.data['set']!);
    final before = app.store.data['set'];
    await app.node.change(id, {'text': 'one', 'note': 'n'});
    expect(app.store.data['set'], before);

    final noteStamp = (await device()).records[id]!.state.fields['note']!.stamp;
    await app.node.change(id, {'text': 'two', 'note': 'n'});
    final changed = (await device()).records[id]!.state;
    expect(changed.fields['note']!.stamp, noteStamp);
    expect(changed.fields['text']!.stamp, greaterThan(noteStamp));

    Future<({Kind kind, int version, Map<String, Object?>? value})>
    now() async => sent(
      other,
      await app.node.writeFile([
        OutgoingRecord(id, memo, const {'text': '', 'note': ''}),
      ], receiver: c.public),
      id,
    );

    app = await reopen(a, app);
    final two = await now();
    expect(two.kind, Kind.data);
    expect(two.value, {'text': 'two', 'note': 'n'});

    await app.node.delete(id);
    await expectLater(
      app.node.change(id, {'text': 'x', 'note': ''}),
      throwsStateError,
    );
    app = await reopen(a, app);
    final deleted = await now();
    expect(deleted.kind, Kind.delete);
    expect(deleted.version, greaterThan(two.version));

    await app.node.undelete(id);
    app = await reopen(a, app);
    final back = await now();
    expect(back.kind, Kind.data);
    expect(back.value, {'text': 'two', 'note': 'n'});
    expect(back.version, greaterThan(deleted.version));
    await expectLater(
      app.node.create(id, memo, {'text': '', 'note': ''}),
      throwsStateError,
    );
  });

  test('the steps of the user are checked against the state', () async {
    final app = await open(a, 'Notes');
    final id = newRecordId();
    await expectLater(
      app.node.create('no uuid', memo, const {'text': '', 'note': ''}),
      throwsArgumentError,
    );
    await expectLater(
      app.node.change(id, const {'text': '', 'note': ''}),
      throwsStateError,
    );
    await expectLater(app.node.delete(id), throwsStateError);
    await app.node.create(id, memo, const {'text': 'x', 'note': ''});
    await expectLater(app.node.undelete(id), throwsStateError);
  });

  test('a change of a type the app does not read uses the description '
      'the set holds, and a list changes per element', () async {
    final store = MemoryStore();
    final node = await AxtNode.open(
      store: store,
      signingSeed: a.seed,
      manifest: manifest('Notes'),
    );
    final id = newRecordId();
    final target = newRecordId();
    await node.create(id, note, {'text': 'one', 'links': <Object?>[]});
    final link = relation(newRecordId(), recordTarget(target, null));
    await node.change(id, {
      'text': 'one',
      'links': [link],
    });
    final device = await SetDevice.fromSnapshot(a.seed, store.data['set']!);
    final fields = device.records[id]!.state.fields.keys;
    expect(fields.where((f) => f.startsWith('links/')), hasLength(1));
  });

  test('a record of the set given as deleted goes as its state is', () async {
    final app = await open(a, 'Notes');
    final other = await open(c, 'Other');
    final id = newRecordId();
    final value = {'text': 'one', 'note': 'n'};
    await app.node.create(id, memo, value);
    final file = await app.node.writeFile([
      OutgoingRecord.deleted(id),
    ], receiver: c.public);
    final message = await sent(other, file, id);
    expect(message.kind, Kind.data);
    expect(message.value, value);
  });

  test('a step takes no stamp when the clock is past every stamp', () async {
    var now = DateTime.now();
    final node = await AxtNode.open(
      store: MemoryStore(),
      signingSeed: a.seed,
      manifest: manifest('Notes'),
      readers: [memo],
      clock: () => now,
    );
    final other = await open(c, 'Other');
    final id = newRecordId();
    final value = {'text': 'one', 'note': 'n'};
    await node.create(id, memo, value);
    Future<void> file(List<OutgoingRecord> shared) async => other.node.apply(
      await other.node.inspect(
        await node.writeFile(shared, receiver: c.public),
      ),
      acceptSender: true,
      onRecord: other.handlers.onRecord,
      currentValue: other.handlers.currentValue,
    );
    await file([OutgoingRecord(id, memo, value)]);
    await file(const []);
    // From 2^47 milliseconds on, a stamp is above the largest long
    // (sync.md, section 2.2).
    now = DateTime.fromMillisecondsSinceEpoch(1 << 47, isUtc: true);
    await expectLater(
      node.create(newRecordId(), memo, value),
      throwsStateError,
    );
    await expectLater(
      node.writeFile([OutgoingRecord(id, memo, value)], receiver: c.public),
      throwsStateError,
    );
  });

  test('a change of a record of an earlier version of its type takes the '
      'latest version the set holds', () async {
    final store = MemoryStore();
    final node = await AxtNode.open(
      store: store,
      signingSeed: a.seed,
      manifest: manifest('Notes'),
    );
    final other = await open(c, 'Other');
    final first = newRecordId();
    await node.create(first, memo, {'text': 'one', 'note': 'n'});
    await node.create(newRecordId(), memoV2, {
      'text': 'two',
      'note': 'n',
      'mood': 'calm',
    });
    await node.change(first, {'text': 'one', 'note': 'n', 'mood': 'glad'});
    final file = await node.writeFile([
      OutgoingRecord.deleted(first),
    ], receiver: c.public);
    final preview = await other.node.inspect(file);
    final message = preview.file.records.singleWhere(
      (m) => m.envelope.record!.id == first,
    );
    expect(message.envelope.kind, Kind.data);
    // The record goes with the latest version of its type.
    final fingerprint = SingleObjectHeader.parse(
      Uint8List.sublistView(message.envelope.body),
    ).fingerprint;
    expect(fingerprint, memoV2.fingerprint);
  });

  test('a record with a field of a later version than the app writes is '
      'not sent (sync.md, section 5.1)', () async {
    final app = await open(a, 'Notes');
    final other = await open(c, 'Other');
    final id = newRecordId();
    await app.node.create(id, memoV2, {
      'text': 'one',
      'note': 'n',
      'mood': 'calm',
    });
    final file = await app.node.writeFile([
      OutgoingRecord.deleted(id),
    ], receiver: c.public);
    final preview = await other.node.inspect(file);
    expect(
      preview.file.records.where((m) => m.envelope.record!.id == id),
      isEmpty,
    );
  });

  test('a device without a reader of the type gets the record and can '
      'change it', () async {
    final first = await open(a, 'Notes');
    final store = MemoryStore();
    final second = App(
      await AxtNode.open(
        store: store,
        signingSeed: b.seed,
        manifest: manifest('Notes'),
      ),
      store,
    );
    await join(first, second);
    final id = newRecordId();
    await first.node.create(id, memo, {'text': 'one', 'note': 'n'});
    final (near, _, _, ended) = await connect(first, second);
    await until(() => second.data.containsKey(id));
    expect(second.data[id], {'text': 'one', 'note': 'n'});
    await near.close();
    await ended;
    // The description came with the offer of the other device.
    await second.node.change(id, {'text': 'two', 'note': 'n'});
  });

  test('a record whose type the device no longer describes is read with '
      'the schema of its fields, and cannot be changed', () async {
    final store = MemoryStore();
    final id = newRecordId();
    final value = {'text': 'one', 'note': 'n'};
    await (await AxtNode.open(
      store: store,
      signingSeed: a.seed,
      manifest: manifest('Notes'),
    )).create(id, memo, value);
    final snapshot =
        jsonDecode(utf8.decode(store.data['set']!)) as Map<String, Object?>;
    store.data['set'] = utf8.encode(
      jsonEncode({...snapshot, 'descriptions': <String, Object?>{}}),
    );
    final node = await AxtNode.open(
      store: store,
      signingSeed: a.seed,
      manifest: manifest('Notes'),
    );
    final other = await open(c, 'Other');
    final file = await node.writeFile([
      OutgoingRecord(id, memo, value),
    ], receiver: c.public);
    expect((await sent(other, file, id)).value, value);
    await expectLater(node.change(id, value), throwsStateError);
  });

  /// [other] sends [records] to [app] in a live connection, after an offer
  /// of memos that [app] takes; ends when [app] acknowledged them.
  Future<List<({String id, int version, Outcome outcome})>> sendLive(
    App other,
    App app,
    List<OutgoingRecord> records, {
    TypeDescription? type,
  }) async {
    type ??= memo;
    final listener = await app.node.listen(
      handlers: app.handlers,
      address: loopback,
    );
    final accepted = listener.connections.first;
    final near = await other.node.connect(
      addresses: [loopback],
      port: listener.port,
      handlers: other.handlers,
      expectedKey: app.node.publicKey,
    );
    final far = await accepted;
    final nearEvents = StreamIterator(near.events);
    final farEvents = StreamIterator(far.events);
    Future<T> next<T>(StreamIterator<ConnectionEvent> events) async {
      while (await events.moveNext().timeout(_wait)) {
        final event = events.current;
        if (event is PeerConnected && event.firstContact) {
          await (identical(events, nearEvents) ? near : far).acceptPeer();
        }
        if (event is T) return event as T;
      }
      throw StateError('no $T');
    }

    await next<ManifestReceived>(nearEvents);
    await next<PeerConnected>(farEvents);
    final offerId = await near.offer([(type: type, count: records.length)]);
    await next<OfferWaiting>(farEvents);
    await far.answerOffer(offerId, {type.name});
    await next<OfferAnswered>(nearEvents);
    await near.send(records);
    final acks = await next<RecordsAcknowledged>(nearEvents);
    await near.close();
    while (await farEvents.moveNext().timeout(_wait)) {}
    await listener.close();
    return acks.records;
  }

  test('a record another app sends to one device reaches the other device '
      'of the set under its sender, also after a reopen', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    // The other app is a set of two devices: its chain goes on too.
    await join(
      other,
      await open(await TestKey.named('other app two'), 'Other'),
    );
    final id = newRecordId();
    await sendLive(other, first, [
      OutgoingRecord(id, memo, {'text': 'from c', 'note': ''}),
    ]);
    expect(first.data[id], {'text': 'from c', 'note': ''});

    final a2 = await reopen(a, first);
    var (near, _, _, ended) = await connect(a2, second);
    await until(() => second.data.containsKey(id));
    final change = second.changes.single;
    expect(change.sender, c.hex);
    expect(change.id, id);
    expect(change.outcome, Outcome.applied);
    expect(change.value, {'text': 'from c', 'note': ''});
    await near.close();
    await ended;

    // A later version of the record follows.
    await sendLive(other, a2, [
      OutgoingRecord(id, memo, {'text': 'again', 'note': ''}),
    ]);
    (near, _, _, ended) = await connect(a2, second);
    await until(() => second.data[id]?['text'] == 'again');
    await near.close();
    await ended;

    // The record is one the second device has when the other app sends it
    // there itself.
    final file = await other.node.writeFile([
      OutgoingRecord(id, memo, {'text': 'again', 'note': ''}),
    ], receiver: b.public);
    final result = await second.node.apply(
      await second.node.inspect(file),
      acceptSender: false,
      onRecord: second.handlers.onRecord,
      currentValue: second.handlers.currentValue,
    );
    expect(result.records.single.result, 'DUPLICATE');
  });

  test('a file of another app read on one device reaches the other device '
      'of the set', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    final id = newRecordId();
    final file = await other.node.writeFile([
      OutgoingRecord(id, memo, {'text': 'filed', 'note': ''}),
    ], receiver: a.public);
    await first.node.apply(
      await first.node.inspect(file),
      acceptSender: true,
      onRecord: first.handlers.onRecord,
      currentValue: first.handlers.currentValue,
    );
    final (near, _, _, ended) = await connect(first, second);
    await until(() => second.data.containsKey(id));
    expect(second.changes.single.sender, c.hex);
    expect(second.data[id], {'text': 'filed', 'note': ''});
    await near.close();
    await ended;
  });

  test('a file of a sibling brings its records of the set before sibling '
      'sync does', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    await join(first, second);
    await first.node.create(newRecordId(), memo, {'text': 'own', 'note': ''});
    first.changes.clear();
    final id = newRecordId();
    final value = {'text': 'early', 'note': ''};
    await second.node.create(id, memo, value);
    final file = await second.node.writeFile([
      OutgoingRecord(id, memo, value),
      OutgoingRecord.deleted(newRecordId()),
    ]);
    final result = await first.node.apply(
      await first.node.inspect(file),
      acceptSender: false,
      onRecord: first.handlers.onRecord,
      currentValue: first.handlers.currentValue,
    );
    expect([for (final r in result.records) r.result], ['APPLIED', 'IGNORED']);
    expect(first.data[id], value);
    expect(first.changes.single.sender, a.hex);
  });

  test('the days between two steps pass for the set device', () async {
    final store = MemoryStore();
    var now = DateTime.utc(2026, 12, 6, 23);
    Future<AxtNode> node() => AxtNode.open(
      store: store,
      signingSeed: a.seed,
      manifest: manifest('Notes'),
      readers: [memo],
      clock: () => now,
    );
    int day() =>
        (jsonDecode(utf8.decode(store.data['set']!))
                as Map<String, Object?>)['day']!
            as int;
    await (await node()).create(newRecordId(), memo, {'text': '', 'note': ''});
    expect(day(), 0);
    now = now.add(const Duration(hours: 2));
    await (await node()).create(newRecordId(), memo, {'text': '', 'note': ''});
    expect(day(), 1);
    now = now.add(const Duration(days: 3));
    await (await node()).create(newRecordId(), memo, {'text': '', 'note': ''});
    expect(day(), 4);
  });

  test('a STALE of another app gives a lone device a version above the '
      'other app\'s', () async {
    final app = await open(a, 'Notes');
    final other = await open(c, 'Other');
    final id = newRecordId();
    await app.node.create(id, memo, {'text': 'one', 'note': ''});
    final backup = MemoryStore()..data.addAll(app.store.data);
    await app.node.change(id, {'text': 'two', 'note': ''});
    await sendLive(app, other, [
      OutgoingRecord(id, memo, const {'text': 'two', 'note': ''}),
    ]);

    // The device restored the backup, from before its change.
    final restored = await open(a, 'Notes', backup);
    Future<Outcome> send() async => (await sendLive(restored, other, [
      OutgoingRecord(id, memo, const {'text': 'one', 'note': ''}),
    ])).single.outcome;
    expect(await send(), Outcome.stale);
    expect(await send(), Outcome.applied);
    expect(other.data[id], {'text': 'one', 'note': ''});
  });

  test('what the owner changes in a received record reaches the other '
      'device of the set', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    final id = newRecordId();
    await sendLive(other, first, [
      OutgoingRecord(id, memo, {'text': 'from c', 'note': ''}),
    ]);
    await expectLater(
      first.node.changeReceived(c.hex, newRecordId(), const {}),
      throwsArgumentError,
    );
    await first.node.changeReceived(c.hex, id, {
      'text': 'from c',
      'note': 'mine',
    });
    // Nothing differs from what the sender sent: no change.
    await first.node.changeReceived(c.hex, id, {'text': 'from c'});
    var (near, _, _, ended) = await connect(first, second);
    await until(() => second.data[id]?['note'] == 'mine');
    expect(second.changes.last.sender, c.hex);
    expect(second.data[id], {'text': 'from c', 'note': 'mine'});
    await near.close();
    await ended;

    await second.node.deleteReceived(c.hex, id);
    first.changes.clear();
    (near, _, _, ended) = await connect(second, first);
    await until(() => first.changes.isNotEmpty);
    expect(first.changes.single.kind, RecordChangeKind.deleted);
    expect(first.changes.single.value, isNull);
    await near.close();
    await ended;
  });

  test('with two connections to one sibling, a change goes once', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    await join(first, second);
    final (one, _, _, oneEnded) = await connect(first, second);
    final (two, _, _, twoEnded) = await connect(second, first);
    // Both exchanges have begun.
    await Future<void>.delayed(const Duration(milliseconds: 500));
    final id = newRecordId();
    await first.node.create(id, memo, {'text': 'once', 'note': ''});
    await until(() => second.data.containsKey(id));
    await Future<void>.delayed(const Duration(milliseconds: 500));
    expect(second.changes, hasLength(1));
    await one.close();
    await two.close();
    await oneEnded;
    await twoEnded;
  });

  test('a STALE of another app gives a device of a set a version above the '
      'other app\'s once it merged with its sibling', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    final id = newRecordId();
    await first.node.create(id, memo, {'text': 'one', 'note': ''});
    final backup = MemoryStore()..data.addAll(first.store.data);
    await first.node.change(id, {'text': 'two', 'note': ''});
    await sendLive(first, other, [
      OutgoingRecord(id, memo, const {'text': 'two', 'note': ''}),
    ]);

    final restored = await open(a, 'Notes', backup);
    Future<Outcome> send() async => (await sendLive(restored, other, [
      OutgoingRecord(id, memo, const {'text': 'one', 'note': ''}),
    ])).single.outcome;
    expect(await send(), Outcome.stale);
    // Without its sibling, the device keeps the version to pass.
    expect(await send(), Outcome.stale);
    final (near, _, _, ended) = await connect(restored, second);
    await until(() => second.data.containsKey(id));
    await Future<void>.delayed(const Duration(milliseconds: 300));
    await near.close();
    await ended;
    expect(await send(), Outcome.applied);
  });

  test('a deletion another app sends to one device reaches the other '
      'device of the set', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    final id = newRecordId();
    await sendLive(other, first, [
      OutgoingRecord(id, memo, {'text': 'gone soon', 'note': ''}),
    ]);
    await sendLive(other, first, [OutgoingRecord.deleted(id)]);
    final (near, _, _, ended) = await connect(first, second);
    await until(() => second.changes.length == 2);
    expect(second.changes.last.kind, RecordChangeKind.deleted);
    expect(second.data[id], isNull);
    await near.close();
    await ended;
  });

  test('after a removal in its set, a device sends its chain to an app it '
      'knows only by forwards', () async {
    final third = await TestKey.named('set sync third device');
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final removed = await open(third, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    await join(first, removed);
    await sendLive(other, first, [
      OutgoingRecord(newRecordId(), memo, {'text': 'from c', 'note': ''}),
    ]);
    var (near, _, _, ended) = await connect(first, second);
    await until(() => second.changes.isNotEmpty);
    await near.close();
    await ended;

    // The first device removes the third, and the second takes the removal
    // from a file of the first.
    final chain = jsonDecode(utf8.decode(first.store.data['chain']!)) as List;
    first.store.data['chain'] = utf8.encode(
      jsonEncode([
        ...chain,
        {
          r'$bytes': toHex(
            await signedMessage(
              a,
              Kind.deviceRemove,
              AvroCodec(writer: axtSchema('axt.DeviceRemove'))
                  .encodeSingleObject({'device': third.public}),
            ),
          ),
        },
      ]),
    );
    await second.node.apply(
      await second.node.inspect(await first.node.writeFile(const [])),
      acceptSender: false,
      onRecord: second.handlers.onRecord,
      currentValue: second.handlers.currentValue,
    );

    // The other app learns of the removal from the second device.
    (near, _, _, ended) = await connect(second, other);
    await until(() {
      final now = jsonDecode(
        utf8.decode(other.store.data['sender/${a.hex}']!),
      ) as Map<String, Object?>;
      return (now['removed']! as List).contains(third.hex);
    });
    await near.close();
    await ended;
  });

  test('an owner\'s change to a list merged per element goes as the parts '
      'that differ', () async {
    Future<App> notes(TestKey key) async {
      final store = MemoryStore();
      return App(
        await AxtNode.open(
          store: store,
          signingSeed: key.seed,
          manifest: manifestOfNotes('Notes'),
          readers: [note],
        ),
        store,
      );
    }

    final app = await notes(a);
    final other = await notes(c);
    final id = newRecordId();
    final target = recordTarget(newRecordId(), null);
    final r1 = newRecordId();
    final r2 = newRecordId();
    await sendLive(other, app, [
      OutgoingRecord(id, note, {
        'text': 't',
        'links': [relation(r1, target), relation(r2, target)],
      }, withLinks: true),
    ], type: note);
    await app.node.changeReceived(c.hex, id, {
      'text': 't',
      'links': [
        {...relation(r1, target), 'note': 'mine'},
      ],
    });
    final snapshot =
        jsonDecode(utf8.decode(app.store.data['set']!)) as Map<String, Object?>;
    final layer = (snapshot['layers']! as List).single as List;
    final fields = [
      for (final f in ((layer[1] as Map)['state'] as Map)['fields'] as List)
        (f as List).first as String,
    ];
    // The order, the changed relation and the removed one, each a part of
    // its own.
    expect(fields.toSet(), {'links', 'links/$r1', 'links/$r2'});

    // A second change is compared with the owner's layer as well: the
    // relation taken out comes back.
    await app.node.changeReceived(c.hex, id, {
      'text': 't',
      'links': [
        {...relation(r1, target), 'note': 'mine'},
        relation(r2, target),
      ],
    });
    final again =
        jsonDecode(utf8.decode(app.store.data['set']!)) as Map<String, Object?>;
    final layerAgain = (again['layers']! as List).single as List;
    expect(
      {
        for (final f
            in ((layerAgain[1] as Map)['state'] as Map)['fields'] as List)
          (f as List).first as String,
      },
      {'links', 'links/$r1', 'links/$r2'},
    );
  });

  test('a delete kept for the owner is acknowledged APPLIED in the next '
      'connection once the owner gives the record up', () async {
    final first = await open(a, 'Notes');
    final other = await open(c, 'Other');
    final ids = [newRecordId(), newRecordId()];
    const sent = {'text': 'from c', 'note': ''};
    for (final id in ids) {
      await sendLive(other, first, [OutgoingRecord(id, memo, sent)]);
    }
    // The user changes the records in the app, and the app reports it.
    for (final id in ids) {
      first.data[id] = {...sent, 'note': 'mine'};
      await first.node.changeReceived(c.hex, id, {...sent, 'note': 'mine'});
    }
    final kept = [
      for (final id in ids)
        ...await sendLive(other, first, [OutgoingRecord.deleted(id)]),
    ];
    expect([for (final k in kept) k.outcome], [Outcome.kept, Outcome.kept]);
    for (final id in ids) {
      await first.node.giveUpReceived(c.hex, id);
    }

    final listener = await other.node.listen(
      handlers: other.handlers,
      address: loopback,
    );
    final accepted = listener.connections.first;
    final near = await first.node.connect(
      addresses: [loopback],
      port: listener.port,
      handlers: first.handlers,
      expectedKey: other.node.publicKey,
    );
    final far = await accepted;
    final later = await far.events
        .firstWhere((e) => e is RecordsAcknowledged)
        .timeout(_wait);
    await near.close();
    await listener.close();
    expect((later as RecordsAcknowledged).records, [
      for (final k in kept)
        (id: k.id, version: k.version, outcome: Outcome.applied),
    ]);
  });

  test('the owner\'s discard, take back, keep and give up reach the other '
      'device of the set', () async {
    final first = await open(a, 'Notes');
    final second = await open(b, 'Notes');
    final other = await open(c, 'Other');
    await join(first, second);
    final id = newRecordId();
    const sent = {'text': 'from c', 'note': ''};
    await sendLive(other, first, [OutgoingRecord(id, memo, sent)]);
    // The second device shows [expected] after a connection with the first.
    Future<void> synced(Map<String, Object?>? expected) async {
      final (near, _, _, ended) = await connect(first, second);
      await until(() => equals(expected).matches(second.data[id], {}));
      await near.close();
      await ended;
    }

    await first.node.changeReceived(c.hex, id, {...sent, 'note': 'mine'});
    await synced({...sent, 'note': 'mine'});
    await first.node.discardReceived(c.hex, id, ['note', 'text']);
    await synced(sent);

    await first.node.deleteReceived(c.hex, id);
    await synced(null);
    await first.node.undeleteReceived(c.hex, id);
    await synced(sent);

    // The sender deletes the record the owner changed: the owner keeps it,
    // then gives it up.
    await first.node.changeReceived(c.hex, id, {...sent, 'note': 'mine'});
    await sendLive(other, first, [OutgoingRecord.deleted(id)]);
    await first.node.keepReceived(c.hex, id);
    await synced({...sent, 'note': 'mine'});
    await first.node.giveUpReceived(c.hex, id);
    await synced(null);
  });
}
