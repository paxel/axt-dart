import 'dart:typed_data';

import 'package:axt_protocol/axt_protocol.dart';
import 'package:test/test.dart';

Map<String, Object?> field(String name, String brick, {bool required = true}) =>
    {
      'name': name,
      'doc': 'The $name.',
      'texts': <String, Object?>{},
      'required': required,
      'kind': {brick: <String, Object?>{}},
    };

TypeDescription memo(int version, List<Map<String, Object?>> fields) =>
    TypeDescription.fromJson({
      'name': 'memo',
      'doc': 'A memo.',
      'texts': <String, Object?>{},
      'kind': {
        'axt.ObjectField': {
          'name': 'org.example.Memo',
          'version': version,
          'fields': fields,
        },
      },
    });

void main() {
  final v1 = memo(1, [field('text', 'axt.StringField')]);
  final v2 = memo(2, [
    field('text', 'axt.StringField'),
    field('note', 'axt.StringField', required: false),
  ]);
  final other = memo(3, [field('text', 'axt.BooleanField')]);

  test('a value goes to bytes and back', () {
    final bytes = v1.encode({'text': 'vet'});
    expect(bytes, [6, 0x76, 0x65, 0x74]);
    expect(v1.decode(bytes), {'text': 'vet'});
  });

  test('bytes of another version are resolved', () {
    final bytes = v1.encode({'text': 'vet'});
    final value = v2.decodeFrom(bytes, writer: v1);
    expect(value['text'], 'vet');
    expect(value.keys, ['text', 'note']);
  });

  test('a value that is not of the schema is a wrong argument', () {
    expect(() => v1.encode({'text': 1}), throwsArgumentError);
  });

  test('bytes that are no record, or versions that do not resolve', () {
    expect(
      () => v1.decode(Uint8List.fromList([7])),
      throwsA(
        isA<AxtException>().having(
          (e) => e.code,
          'code',
          ErrorCode.undecodable,
        ),
      ),
    );
    expect(
      () => other.decodeFrom(v1.encode({'text': 'x'}), writer: v1),
      throwsA(
        isA<AxtException>().having(
          (e) => e.code,
          'code',
          ErrorCode.doesNotResolve,
        ),
      ),
    );
  });
}
