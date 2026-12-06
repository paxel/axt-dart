import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:axt_protocol/examples.dart' show Appointment;
import 'package:axt_protocol/src/bricks.dart' show descriptionFromJson;
import 'package:axt_protocol/src/ed25519.dart' show sign;
import 'package:axt_protocol/src/envelope.dart';
import 'package:axt_protocol/src/record_decoder.dart' show parseTypeSchema;
import 'package:axt_protocol/src/siblings.dart';
import 'package:axt_protocol/src/signing.dart';
import 'package:axt_protocol/src/sync.dart';
import 'package:test/test.dart';

import 'key_fixtures.dart';
import 'node_test.dart' as node show manifest;

final String text = Appointment.avroType.schemaJson;
final Schema schema = parseTypeSchema(text);
final String fp = fingerprintOf(text);
const String type = 'axt.example.v1.Appointment';
const String x = '3f2c8a5e-9b1d-4c7e-8a6f-2d4b5c6e7f80';
const String y = '3f2c8a5e-9b1d-4c7e-8a6f-2d4b5c6e7f81';
const String relation = '11111111-2222-4333-8444-555555555555';

Uint8List unhex(String hex) => Uint8List.fromList([
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);

/// The description of the appointment, as the vectors give it.
final Map<String, Object?> description = () {
  final vectors =
      (jsonDecode(File('test/vectors/sync.json').readAsStringSync())
              as Map<String, Object?>)['vectors']!
          as List<Object?>;
  for (final v in vectors.cast<Map<String, Object?>>()) {
    if (v['op'] != 'siblings') continue;
    final device = (v['input']! as Map)['device']! as Map<String, Object?>;
    for (final d in device['descriptions']! as List<Object?>) {
      if (jsonEncode(d).contains(type)) return descriptionFromJson(d);
    }
  }
  throw StateError('no description of the appointment');
}();

Map<String, Object?> appointment(String title) => {
  'title': title,
  'start': {
    'year': 2025,
    'month': 11,
    'day': 18,
    'hour': 9,
    'minute': 0,
    'second': 0,
    'millisecond': 0,
    'zone': null,
    'offset_seconds': null,
    'instant_ms': null,
  },
  'end': null,
  'all_day': false,
  'location': '',
  'notes': '',
  'reminders': <Object?>[],
  'relations': <Object?>[],
  'extensions': <Object?>[],
};

/// The value of a string field.
Uint8List string(String value) => Uint8List.fromList([
  ...longBytes(utf8.encode(value).length),
  ...utf8.encode(value),
]);

Future<Uint8List> message(
  TestKey signer,
  Kind kind,
  RecordRef? record,
  Uint8List body,
) async {
  final unsigned = encodeMessage(
    Envelope(
      kind: kind,
      sender: signer.public,
      record: record,
      body: body,
      signature: Uint8List(64),
    ),
  );
  final signature = await sign(signer.seed, signedBytesOfLiveMessage(unsigned));
  return unsigned..setAll(unsigned.length - 64, signature);
}

Uint8List body(Kind kind, Map<String, Object?> value) =>
    AvroCodec(writer: axtRawSchema(kind.bodySchema!)).encodeSingleObject(value);

Future<Uint8List> data(TestKey signer, String id, int version) => message(
  signer,
  Kind.data,
  RecordRef(id, version),
  AvroCodec(writer: schema).encodeSingleObject(appointment('Vet')),
);

Future<Uint8List> delete(TestKey signer, String id, int version) =>
    message(signer, Kind.delete, RecordRef(id, version), Uint8List(0));

Future<Uint8List> forward(
  TestKey sibling,
  TestKey to,
  String id,
  Uint8List inner, [
  String? schemaText,
]) => message(
  sibling,
  Kind.forward,
  RecordRef(id, 1),
  body(Kind.forward, {'to': to.public, 'message': inner, 'schema': schemaText}),
);

Future<Uint8List> proposal(
  TestKey signer,
  TestKey to,
  String id,
  String proposalId,
  Map<String, Uint8List> fields,
) => message(
  signer,
  Kind.proposal,
  RecordRef(id, 1),
  body(Kind.proposal, {
    'to': to.public,
    'proposal_id': proposalId,
    'fields': [
      for (final e in fields.entries)
        {'name': e.key, 'schema': unhex(fp), 'value': e.value},
    ],
  }),
);

String forwardId(int n) =>
    'f0000000-0000-4000-8000-${n.toRadixString(16).padLeft(12, '0')}';

void main() {
  late TestKey own;
  late TestKey sibling;
  late TestKey a;
  late TestKey b;
  late TestKey c;

  setUpAll(() async {
    own = await TestKey.named('sync device');
    sibling = await TestKey.named('sync sibling');
    a = await TestKey.named('sync other a');
    b = await TestKey.named('sync other b');
    c = await TestKey.named('sync other c');
  });

  /// A device; with [accepted], each sibling has accepted its offer of the
  /// appointment.
  Future<SetDevice> device({
    List<String> siblings = const [],
    List<String> others = const [],
    List<String> offerIds = const [],
    List<String> requestIds = const [],
    int forwards = 0,
    List<Map<String, Object?>>? descriptions,
    OnDelete onDelete = OnDelete.delete,
    bool accepted = false,
  }) async {
    final d = await SetDevice.create(
      own.seed,
      siblings,
      others: others,
      offerIds: offerIds,
      requestIds: requestIds,
      forwardIds: [for (var i = 1; i <= forwards; i++) forwardId(i)],
      descriptions: descriptions ?? [description],
      onDelete: onDelete,
    );
    if (accepted) {
      for (final s in siblings) {
        d.holdAccepted(s, [fp]);
      }
    }
    return d;
  }

  group('a step without what it needs', () {
    test('a stamp needs a random part', () async {
      final d = await device();
      d.at(1000, []);
      expect(
        () => d.userChange(x, type, ChangeAction.create, {
          'title': string('A'),
        }, unhex(fp)),
        throwsStateError,
      );
    });

    test('an offer needs an id', () async {
      final d = await device(siblings: [sibling.hex]);
      d.at(1000, [1, 2]);
      expect(
        () => d.userChange(x, type, ChangeAction.create, {
          'title': string('A'),
        }, unhex(fp)),
        throwsStateError,
      );
    });

    test('an offer needs a description of its schema', () async {
      final d = await device(
        siblings: [sibling.hex],
        offerIds: [forwardId(9)],
        descriptions: [],
      );
      d.at(1000, [1]);
      final m = await data(own, x, 1);
      expect(() => d.fileRecord(m, text), throwsStateError);
    });

    test('a forward needs an id', () async {
      final d = await device(siblings: [sibling.hex], others: [a.hex]);
      final m = await data(a, x, 1);
      expect(() => d.take(m, text), throwsStateError);
    });
  });

  group('messages that fail the first steps', () {
    test('bytes that are no message and a signature that does not verify '
        'are dropped without an error', () async {
      final d = await device(siblings: [sibling.hex]);
      final (none, nothing) = await d.receive(Uint8List.fromList([1, 2, 3]));
      expect(none, isNull);
      expect(nothing, isEmpty);
      final m = await message(
        sibling,
        Kind.resync,
        RecordRef(forwardId(1), 1),
        body(Kind.resync, {'to': own.public}),
      );
      final (outcome, sent) = await d.receive(tampered(m));
      expect(outcome, isNull);
      expect(sent, isEmpty);
    });
  });

  group('the keys of other apps', () {
    test('a chain message that fails its checks is not taken', () async {
      final d = await device(others: [a.hex]);
      final m = await deviceAdd(a, b, proof: Uint8List(64));
      final did = await d.take(m, null);
      expect(did.taken, isFalse);
      expect(did.sent, isEmpty);
    });

    test('an addition that joins a sender of one key to one of more keys '
        'moves its records, layers and forwards', () async {
      final d = await device(
        siblings: [sibling.hex],
        others: [a.hex, b.hex],
        forwards: 8,
        accepted: true,
      );
      d.at(1000, []);
      expect((await d.take(await data(a, x, 1), text)).outcome, 'APPLIED');
      expect((await d.take(await data(a, y, 1), text)).outcome, 'APPLIED');
      for (final id in [x, y]) {
        d.at(2000, [1, 2]);
        final (made, _) = await d.layerChange(a.hex, id, 'set', {
          'title': string('Mine'),
        });
        expect(made, isTrue);
      }
      d.at(3000, []);
      expect((await d.take(await deviceAdd(b, c), null)).taken, isTrue);
      d.at(4000, [3, 4]);
      expect((await d.take(await deviceAdd(b, a), null)).taken, isTrue);
      final info = d.senderInfo(a.hex)!;
      expect(info.current, unorderedEquals([a.hex, b.hex, c.hex]));
      expect(info.sender.records.keys, unorderedEquals([x, y]));
      expect(d.layerOf(info.sender, x), isNotNull);
      expect(d.layerOf(info.sender, y), isNotNull);
    });

    test('an addition by a sender of one key to one of more keys joins it '
        'to that sender', () async {
      final d = await device(others: [a.hex, b.hex]);
      d.at(1000, []);
      expect((await d.take(await deviceAdd(b, c), null)).taken, isTrue);
      expect((await d.take(await deviceAdd(a, b), null)).taken, isTrue);
      expect(
        d.senderInfo(a.hex)!.current,
        unorderedEquals([a.hex, b.hex, c.hex]),
      );
    });

    test('an acknowledged forward of a removal lets the forwards the '
        'sibling refused for that key go again', () async {
      final d = await device(
        siblings: [sibling.hex],
        others: [a.hex],
        forwards: 4,
      );
      d.at(1000, []);
      await d.take(await deviceAdd(a, b), null);
      final removal = await d.take(await deviceRemove(a, b), null);
      expect(removal.taken, isTrue);
      expect(removal.sent, hasLength(1));
      final ack = await message(
        sibling,
        Kind.ack,
        null,
        body(Kind.ack, {
          'to': own.public,
          'records': [
            {
              'id': forwardId(2),
              'version': 1,
              'outcome': 'APPLIED',
              'receiver_version': 1,
              'kept_fields': <String>[],
            },
          ],
        }),
      );
      final (_, sent) = await d.receive(ack);
      expect(sent, isEmpty);
      expect(d.senderInfo(a.hex)!.kept.last.delivered, [sibling.hex]);
    });

    test('a forwarded addition by a removed key waits for its removal to '
        'be undone', () async {
      final d = await device(
        siblings: [sibling.hex],
        others: [a.hex, c.hex],
        forwards: 4,
      );
      d.at(1000, []);
      await d.take(await deviceAdd(a, b), null);
      await d.take(await deviceRemove(b, a), null);
      final m = await forward(
        sibling,
        own,
        forwardId(7),
        await deviceAdd(a, c),
      );
      final (outcome, _) = await d.receive(m);
      expect(outcome, 'APPLIED');
      expect(d.senderInfo(c.hex)!.current, [c.hex]);
    });

    test('a forward of a forgotten key rolls back when the message inside '
        'fails a step', () async {
      final d = await device(
        siblings: [sibling.hex],
        others: [a.hex, b.hex],
        requestIds: [forwardId(8)],
      );
      d.at(1000, []);
      d.forget(b.hex);
      final m = await forward(
        sibling,
        own,
        forwardId(7),
        await data(b, x, 0),
        text,
      );
      final (outcome, sent) = await d.receive(m);
      expect(outcome, isNull);
      expect(sent, hasLength(1));
      expect(d.senderInfo(b.hex), isNull);
      expect(d.forgotten.single.origin, b.hex);
    });

    test('a forwarded proposal of an unknown key makes it known', () async {
      final d = await device(siblings: [sibling.hex]);
      d.at(1000, []);
      final inner = await proposal(a, own, x, forwardId(5), {
        'title': string('Theirs'),
      });
      final (outcome, _) = await d.receive(
        await forward(sibling, own, forwardId(7), inner),
      );
      expect(outcome, 'APPLIED');
      expect(d.proposalsOf(a.hex).proposals, hasLength(1));
    });
  });

  group('a restore', () {
    test('keeps the senders the device knows from its own records', () async {
      final d = await device(
        siblings: [sibling.hex],
        others: [a.hex],
        requestIds: [forwardId(8)],
      );
      d.at(1000, []);
      final sent = await d.restore(0, [], bytesOf: (v) => unhex(v! as String));
      expect(sent, hasLength(1));
      expect(d.senderInfo(a.hex)!.sender.first, a.hex);
    });
  });

  group('the owner layer', () {
    test('a keep takes the higher version of a keep it holds, and an '
        'acknowledgement owed for an older version goes', () async {
      final d = await device(
        siblings: [sibling.hex],
        others: [a.hex],
        forwards: 8,
        onDelete: OnDelete.keep,
        accepted: true,
      );
      d.at(1000, []);
      await d.take(await data(a, x, 1), text);
      d.at(2000, [1, 2]);
      await d.layerChange(a.hex, x, 'set', {'title': string('Mine')});
      d.at(3000, [3, 4]);
      expect((await d.take(await delete(a, x, 2), null)).outcome, 'KEPT');
      d.at(4000, []);
      final later = await forward(
        sibling,
        own,
        forwardId(7),
        await data(a, x, 3),
        text,
      );
      expect((await d.receive(later)).$1, 'APPLIED');
      d.at(5000, [5, 6]);
      expect((await d.layerChange(a.hex, x, 'give_up', {})).$1, isTrue);
      d.at(6000, [10, 11]);
      expect((await d.take(await delete(a, x, 4), null)).outcome, 'KEPT');
      final sender = d.senderInfo(a.hex)!.sender;
      expect(d.layerOf(sender, x)!.state.keep!.version, 4);
      final change = await message(
        sibling,
        Kind.change,
        RecordRef(x, 900000000000),
        body(Kind.change, {
          'to': own.public,
          'origin': a.public,
          'type': type,
          'state': 900000000000,
          'whole': false,
          'removal': null,
          'keep': {
            'stamp': 900000000000,
            'device': sibling.public,
            'version': 10,
            'given_up': false,
          },
          'fields': <Object?>[],
        }),
      );
      d.at(7000, [12]);
      expect((await d.receive(change)).$1, 'APPLIED');
      expect(d.layerOf(sender, x)!.state.keep!.version, 10);
      d.at(8000, [13, 14]);
      expect((await d.layerChange(a.hex, x, 'keep', {})).$1, isTrue);
      expect(d.layerOf(sender, x)!.state.keep!.version, 10);
    });
  });

  group('an answer to a proposal', () {
    Future<SetDevice> holding(Map<String, Uint8List> fields) async {
      final d = await device(others: [a.hex]);
      d.hold(
        x,
        SetRecord(
          type,
          SyncState({
            for (final e in fields.entries)
              e.key: FieldState(e.value, unhex(fp), 5, own.public),
          }, stateStamp: 6),
        ),
      );
      await d.share(x, a.hex, true);
      return d;
    }

    test('accepted removes an element and sets a whole list', () async {
      final element = Uint8List.fromList([
        2,
        ...AvroCodec(
          writer:
              (fieldNamed(schema, 'relations')!.schema as ArraySchema).items,
        ).encode({
          'id': relation,
          'kind': 'axt.related',
          'target': {'uri': 'https://example.org/', 'text': ''},
          'note': '',
          'start': null,
          'end': null,
          'attributes': <String, Object?>{},
        }),
      ]);
      final d = await holding({
        'title': string('Vet'),
        'relations': orderValue([relation]),
        'relations/$relation': element,
      });
      d.at(1000, []);
      final m = await proposal(a, own, x, forwardId(5), {
        'relations/$relation': Uint8List.fromList([0]),
        'notes': string('n'),
      });
      expect((await d.take(m, null)).taken, isTrue);
      d.at(2000, [1, 2]);
      final (made, _) = await d.answerProposal(a.hex, forwardId(5), 'ACCEPTED');
      expect(made, isTrue);
      final state = d.records[x]!.state;
      expect(orderOf(state.fields['relations']!.value!), isEmpty);
      expect(state.fields['relations/$relation']!.value, [0]);

      final whole = await proposal(a, own, x, forwardId(6), {
        'relations': Uint8List.fromList([0]),
      });
      d.at(3000, []);
      expect((await d.take(whole, null)).taken, isTrue);
      d.at(4000, [3, 4]);
      expect(
        (await d.answerProposal(a.hex, forwardId(6), 'ACCEPTED')).$1,
        isTrue,
      );
    });

    test('accepted is barred for a part within an extension of a type the '
        'device does not hold', () async {
      final d = await holding({'title': string('Vet')});
      d.at(1000, []);
      final m = await proposal(a, own, x, forwardId(5), {
        'extensions/org.example.catalog.CatExtension/fur': string('grey'),
      });
      expect((await d.take(m, null)).taken, isTrue);
      d.at(2000, [1, 2]);
      final (made, _) = await d.answerProposal(a.hex, forwardId(5), 'ACCEPTED');
      expect(made, isFalse);
    });
  });

  group('a snapshot', () {
    test('a device rebuilt from its snapshot gives the same snapshot and '
        'goes on as the device would', () async {
      Future<SetDevice> played() async {
        final d = await device(
          siblings: [sibling.hex],
          others: [a.hex],
          forwards: 8,
          onDelete: OnDelete.keep,
          accepted: true,
        );
        d.at(1000, []);
        await d.take(await data(a, x, 1), text);
        d.at(2000, [1, 2]);
        await d.layerChange(a.hex, x, 'set', {'title': string('Mine')});
        d.at(3000, [3, 4]);
        await d.take(await delete(a, x, 2), null);
        d.at(4000, [5, 6]);
        await d.userChange(y, type, ChangeAction.create, {
          'title': string('Own'),
        }, unhex(fp));
        return d;
      }

      final d = await played();
      final first = d.snapshot();
      final rebuilt = await SetDevice.fromSnapshot(own.seed, first);
      expect(rebuilt.keyHex, d.keyHex);
      expect(rebuilt.snapshot(), first);

      for (final device in [d, rebuilt]) {
        device.at(5000, [7, 8]);
        await device.userChange(y, type, ChangeAction.set, {
          'title': string('Again'),
        }, unhex(fp));
      }
      expect(rebuilt.snapshot(), d.snapshot());
    });

    test('a snapshot keeps the manifests the device passes on', () async {
      final second = await TestKey.named('sync second sibling');
      final d = await device(
        siblings: [sibling.hex, second.hex],
        offerIds: [forwardId(8), forwardId(9)],
      );
      d.at(1000, []);
      final manifest = await signedMessage(
        sibling,
        Kind.manifest,
        AvroCodec(writer: axtSchema('axt.Manifest'))
            .encodeSingleObject({...node.manifest('Notes'), 'revision': 1}),
      );
      await d.receive(manifest, sibling.hex);
      final first = d.snapshot();
      final rebuilt = await SetDevice.fromSnapshot(own.seed, first);
      expect(rebuilt.snapshot(), first);
      expect(rebuilt.takePassed().single.$1, second.hex);
    });

    test(
      'a snapshot with a part of a state of no known kind is refused',
      () async {
        final d = await device(
          siblings: [sibling.hex],
          offerIds: [forwardId(9)],
          accepted: true,
        );
        d.at(1000, [1, 2]);
        await d.userChange(y, type, ChangeAction.create, {
          'title': string('Own'),
        }, unhex(fp));
        var changed = false;
        Object? retag(Object? json) {
          if (json is Map) {
            return {for (final e in json.entries) e.key: retag(e.value)};
          }
          if (json is List) {
            if (!changed && json.length == 3 && json[0] == 'field') {
              changed = true;
              return ['none', json[1], json[2]];
            }
            return [for (final v in json) retag(v)];
          }
          return json;
        }

        final json = retag(jsonDecode(utf8.decode(d.snapshot())));
        expect(changed, isTrue);
        await expectLater(
          SetDevice.fromSnapshot(own.seed, utf8.encode(jsonEncode(json))),
          throwsFormatException,
        );
      },
    );
  });
}
