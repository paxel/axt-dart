import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:axt_protocol/src/bricks.dart' show descriptionToJson;
import 'package:axt_protocol/src/conformance_adapter.dart' show answer;
import 'package:axt_protocol/src/envelope.dart';
import 'package:axt_protocol/src/sync_adapter.dart' show snapshotEveryStep;
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';

String hex(List<int> bytes) =>
    [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')].join();

Uint8List unhex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

/// [value] as JSON with the members of each object sorted, as Python's
/// `json.dumps(..., sort_keys=True)` orders the entries of a step.
String sortedJson(Object? value) => jsonEncode(_sorted(value));

Object? _sorted(Object? value) => switch (value) {
  Map() => {
    for (final k in value.keys.cast<String>().toList()..sort())
      k: _sorted(value[k]),
  },
  List() => [for (final v in value) _sorted(v)],
  _ => value,
};

Map<String, Object?>? _ref(RecordRef? r) =>
    r == null ? null : {'id': r.id, 'version': '${r.version}'};

/// What a message the device sent says, as `conformance/run.py` compares
/// it: one entry for the message, or for an ACK one for each of its
/// entries, every long written as a Stamp.
List<Map<String, Object?>> said(String hexed) {
  final envelope = decodeMessage(unhex(hexed));
  final kind = envelope.kind;
  final d = decodeBody(kind, envelope.body)! as Map<String, Object?>;
  final base = <String, Object?>{
    'kind': kind.symbol,
    'to': hex(d['to']! as Uint8List),
  };
  switch (kind) {
    case Kind.forward:
      final text = d['schema'] as String?;
      return [
        {
          ...base,
          'record': _ref(envelope.record),
          'message_hash': hex(sha256.convert(d['message']! as Uint8List).bytes),
          'schema_hash': text == null
              ? null
              : hex(sha256.convert(utf8.encode(text)).bytes),
        },
      ];
    case Kind.change:
      final r = d['removal'] as Map<String, Object?>?;
      final k = d['keep'] as Map<String, Object?>?;
      final origin = d['origin'] as Uint8List?;
      return [
        {
          ...base,
          if (origin != null) ...{
            'origin': hex(origin),
            'keep': k == null
                ? null
                : {
                    'stamp': '${k['stamp']}',
                    'device': hex(k['device']! as Uint8List),
                    'version': '${k['version']}',
                    'given_up': k['given_up'],
                  },
          },
          'record': _ref(envelope.record),
          'type': d['type'],
          'state': '${d['state']}',
          'whole': d['whole'],
          'removal': r == null
              ? null
              : {
                  'stamp': '${r['stamp']}',
                  'device': hex(r['device']! as Uint8List),
                  'stands': r['stands'],
                },
          'fields': {
            for (final f in (d['fields']! as List).cast<Map<String, Object?>>())
              f['name']! as String: {
                'value': f['value'] == null
                    ? null
                    : hex(f['value']! as Uint8List),
                'schema': hex(f['schema']! as Uint8List),
                'stamp': '${f['stamp']}',
                'device': hex(f['device']! as Uint8List),
              },
          },
        },
      ];
    case Kind.ack:
      return [
        for (final e in (d['records']! as List).cast<Map<String, Object?>>())
          {
            ...base,
            'id': e['id'],
            'version': '${e['version']}',
            'outcome': e['outcome'],
            'receiver_version': '${e['receiver_version']}',
            'kept_fields': e['kept_fields'],
          },
      ];
    case Kind.error:
      final about = d['record'] as Map<String, Object?>?;
      return [
        {
          ...base,
          'code': d['code'],
          'message_hash': hex(d['message_hash']! as Uint8List),
          'record': about == null
              ? null
              : {'id': about['id'], 'version': '${about['version']}'},
          'fingerprint': d['fingerprint'] == null
              ? null
              : hex(d['fingerprint']! as Uint8List),
          'field': d['field'],
        },
      ];
    case Kind.offer:
      return [
        {
          ...base,
          'offer_id': d['offer_id'],
          'descriptions': [
            for (final t in (d['types']! as List).cast<Map<String, Object?>>())
              descriptionToJson(t['description']! as Map<String, Object?>),
          ],
        },
      ];
    case Kind.accept:
      return [
        {
          ...base,
          'offer_id': d['offer_id'],
          'types': [...(d['types']! as List).cast<String>()]..sort(),
        },
      ];
    case Kind.decline:
      final reasons = [
        for (final t in (d['types']! as List).cast<Map<String, Object?>>())
          {'type': t['type'], 'reason': t['reason']},
      ]..sort((a, b) => sortedJson(a).compareTo(sortedJson(b)));
      return [
        {...base, 'offer_id': d['offer_id'], 'types': reasons},
      ];
    case Kind.proposalReply:
      return [
        {
          ...base,
          'record': _ref(envelope.record),
          'proposal_id': d['proposal_id'],
          'answer': d['answer'],
        },
      ];
    default:
      expect(kind, Kind.resync);
      return [
        {...base, 'record': _ref(envelope.record)},
      ];
  }
}

/// A step's answer as the vectors hold it: the messages by what they say,
/// sorted, each FORWARD with its place among those to its sibling.
Map<String, Object?> meaning(Map<String, Object?> got) {
  final entries = <Map<String, Object?>>[];
  final place = <Object?, int>{};
  for (final m in (got['sent']! as List).cast<String>()) {
    for (final entry in said(m)) {
      if (entry['kind'] == 'FORWARD') {
        entry['position'] = place[entry['to']] ?? 0;
        place[entry['to']] = (entry['position']! as int) + 1;
      }
      entries.add(entry);
    }
  }
  entries.sort((a, b) => sortedJson(a).compareTo(sortedJson(b)));
  final passed = [
    for (final p in (got['passed']! as List).cast<Map<String, Object?>>())
      {'to': p['to'], 'manifest': p['manifest']},
  ]..sort((a, b) => sortedJson(a).compareTo(sortedJson(b)));
  return {...got, 'sent': entries, 'passed': passed};
}

void main() {
  final vectors =
      (jsonDecode(File('test/vectors/sync.json').readAsStringSync())
              as Map<String, Object?>)['vectors']!
          as List<Object?>;
  for (final (everyStep, vector) in [
    for (final everyStep in [false, true])
      for (final vector in vectors.cast<Map<String, Object?>>())
        (everyStep, vector),
  ]) {
    if (everyStep && vector['op'] != 'siblings') continue;
    test(
      '${vector['id']}${everyStep ? ' (snapshot every step)' : ''}',
      () async {
        snapshotEveryStep = everyStep;
        addTearDown(() => snapshotEveryStep = false);
        final reply = await answer({
          'id': vector['id'],
          'op': vector['op'],
          'input': vector['input'],
        });
        final expected = vector['expected']! as Map<String, Object?>;
        final output = reply['output']! as Map<String, Object?>;
        if (vector['op'] != 'siblings') {
          expect(output, expected);
          return;
        }
        final want = (expected['steps']! as List).cast<Map<String, Object?>>();
        final got = (output['steps']! as List).cast<Map<String, Object?>>();
        expect(got, hasLength(want.length));
        for (var i = 0; i < want.length; i++) {
          if (!want[i].containsKey('sent')) {
            expect(got[i], want[i], reason: 'step $i');
            continue;
          }
          final sent = [
            ...(want[i]['sent']! as List).cast<Map<String, Object?>>(),
          ]..sort((a, b) => sortedJson(a).compareTo(sortedJson(b)));
          final w = {
            ...want[i],
            'sent': sent,
            'passed': [
              ...(want[i]['passed']! as List).cast<Map<String, Object?>>(),
            ]..sort((a, b) => sortedJson(a).compareTo(sortedJson(b))),
          };
          expect(meaning(got[i]), w, reason: 'step $i');
        }
      },
    );
  }
}
