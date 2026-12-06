import 'dart:convert';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:axt_protocol/examples.dart' show Appointment;
import 'package:axt_protocol/src/conformance_adapter.dart' show answer;
import 'package:axt_protocol/src/record_decoder.dart' show parseTypeSchema;
import 'package:axt_protocol/src/sync.dart';
import 'package:axt_protocol/src/sync_adapter.dart' show catExtensionSchema;
import 'package:test/test.dart';

import 'key_fixtures.dart';

void main() {
  test('a long goes to its bytes and back', () {
    for (final n in [0, 1, -1, 63, 64, 1000, -1000, maxStamp, -maxStamp]) {
      final bytes = Uint8List.fromList(longBytes(n));
      expect(readLong(bytes, 0), (n, bytes.length));
    }
  });

  test('a value is skipped by its schema', () {
    final data = Uint8List(12);
    expect(skipValue(Schema.parse('"float"'), data, 0), 4);
    expect(skipValue(Schema.parse('"double"'), data, 2), 10);
    // A block of one int with its size in bytes, then the end.
    final array = Uint8List.fromList([0x01, 0x02, 0x02, 0x00]);
    expect(
      skipValue(Schema.parse('{"type":"array","items":"int"}'), array, 0),
      4,
    );
  });

  test('a whole list marks each element it lacks removed', () {
    final schema = parseTypeSchema(Appointment.avroType.schemaJson);
    const kept = '11111111-2222-4333-8444-555555555555';
    const gone = '11111111-2222-4333-8444-555555555556';
    const there = '11111111-2222-4333-8444-555555555557';
    FieldState part(List<int> value) =>
        FieldState(Uint8List.fromList(value), Uint8List(8), 1, Uint8List(32));
    final parts = listChange(schema, 'relations', Uint8List.fromList([0]), {
      'relations/$kept': part([2, 1]),
      'relations/$gone': part([0]),
      'relations/$there': FieldState(null, Uint8List(8), 1, Uint8List(32)),
      'title': part([2, 65]),
    });
    expect(parts.keys, unorderedEquals(['relations', 'relations/$kept']));
    expect(parts['relations/$kept'], [0]);
  });

  test('the own extension is that of the highest version, then of the '
      'highest fingerprint', () {
    final one = parseTypeSchema(catExtensionSchema);
    final two = parseTypeSchema(
      jsonEncode(
        (jsonDecode(catExtensionSchema) as Map<String, Object?>)
          ..['axt.version'] = 2,
      ),
    );
    const name = 'org.example.catalog.CatExtension';
    expect(ownExtension(name, {'01': one, '02': two, '03': one})!.$2, '02');
    expect(ownExtension(name, {'01': one, '03': one, '02': one})!.$2, '03');
  });

  group('a session', () {
    late TestKey a;

    setUpAll(() async => a = await TestKey.named('sync other a'));

    Map<String, Object?> session(List<Object?> steps) => {
      'id': 'session',
      'op': 'siblings',
      'input': {
        'device': {
          'seed': toHex(Uint8List(32)),
          'highest': '0',
          'siblings': <String>[],
          'removed': <String>[],
          'others': [a.hex],
          'gone': <String>[],
          'descriptions': <Object?>[],
          'offer_ids': <String>[],
          'request_ids': <String>[],
          'relay': <String>[],
          'manifests': <String, Object?>{},
          'passed': <String, Object?>{},
          'accepted': <String, Object?>{},
          'records': <Object?>[],
          'forgotten': [
            {
              'origin': toHex(List.filled(32, 7)),
              'current': [toHex(List.filled(32, 7))],
              'removed': <String>[],
            },
          ],
          'stopped': [
            {'sender': a.hex, 'id': null},
            {'sender': a.hex, 'id': '3F2C8A5E-9B1D-4C7E-8A6F-2D4B5C6E7F80'},
          ],
          'answers': [
            {
              'sender': a.hex,
              'proposal_id': 'not a uuid',
              'answer': 'DECLINED',
            },
          ],
        },
        'steps': steps,
      },
    };

    test('holds what the app records of forgotten senders and of '
        'proposals', () async {
      final reply = await answer(
        session([
          {'sender': a.hex, 'query': null},
          {'proposals': a.hex},
        ]),
      );
      final steps = (reply['output']! as Map)['steps']! as List<Object?>;
      expect(
        ((steps[0]! as Map)['forgotten']! as List).single,
        containsPair('origin', toHex(List.filled(32, 7))),
      );
      expect((steps[1]! as Map)['answers'], [
        {
          'proposal_id': '00000000-0000-0000-0000-000000000000',
          'answer': 'DECLINED',
        },
      ]);
    });

    test('a step with a random part the device does not draw is a fault of '
        'the input', () async {
      expect(
        () => answer(
          session([
            {
              'flush_acks': true,
              'r': [1],
            },
          ]),
        ),
        throwsStateError,
      );
    });
  });
}
