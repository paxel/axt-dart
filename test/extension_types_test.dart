import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:axt_protocol/axt_protocol.dart';
import 'package:test/test.dart';

import 'key_fixtures.dart';
import 'node_test.dart' show MemoryStore;

Map<String, Object?> field(String name, String brick) => {
  'name': name,
  'doc': 'The $name.',
  'texts': <String, Object?>{},
  'required': brick == 'axt.StringField',
  'kind': {brick: <String, Object?>{}},
};

TypeDescription type(String name, List<Map<String, Object?>> fields) =>
    TypeDescription.fromJson({
      'name': name.split('.').last.toLowerCase(),
      'doc': 'A $name.',
      'texts': <String, Object?>{},
      'kind': {
        'axt.ObjectField': {'name': name, 'version': 1, 'fields': fields},
      },
    });

final TypeDescription pet = type('org.example.Pet', [
  field('name', 'axt.StringField'),
  field('extensions', 'axt.ExtensionField'),
]);
final TypeDescription catFields = type('org.example.CatFields', [
  field('fur', 'axt.StringField'),
]);
final TypeDescription other = type('org.example.Other', [
  field('fur', 'axt.StringField'),
]);

Map<String, Object?> manifest(String name) => {
  'app_name': name,
  'app_url': null,
  'formats': [1],
  'takes': [
    for (final type in ['org.example.Pet', 'org.example.CatFields'])
      {
        'type': type,
        'min_version': 1,
        'max_version': null,
        'purpose': 'It is kept.',
        'purpose_translations': <String, String>{},
      },
  ],
  'any_type': null,
  'sends': null,
  'encryption_key': null,
  'relay': null,
};

Uint8List data(TypeDescription type, Map<String, Object?> value) =>
    AvroCodec(writer: type.schema).encodeSingleObject(value);

void main() {
  late TestKey a, b, c;
  setUpAll(() async {
    a = await TestKey.named('extensions a');
    b = await TestKey.named('extensions b');
    c = await TestKey.named('extensions c');
  });

  Map<String, Object?> petWith(List<Map<String, Object?>> extensions) => {
    'name': 'Tom',
    'extensions': extensions,
  };

  test(
    'the description of an extension known as a reader goes along',
    () async {
      final writer = await AxtNode.open(
        store: MemoryStore(),
        signingSeed: a.seed,
        manifest: manifest('A'),
        readers: [pet, catFields],
      );
      final reader = await AxtNode.open(
        store: MemoryStore(),
        signingSeed: b.seed,
        manifest: manifest('B'),
        readers: [pet],
      );
      final file = await writer.writeFile([
        OutgoingRecord(
          newRecordId(),
          pet,
          petWith([
            {
              'name': 'org.example.CatFields',
              'data': data(catFields, {'fur': 'black'}),
            },
            // A schema of another name is not the extension's.
            {
              'name': 'org.example.Mislabelled',
              'data': data(other, {'fur': 'x'}),
            },
            {'name': 'org.example.Broken', 'data': Uint8List(3)},
          ]),
        ),
      ], receiver: b.public);
      final preview = await reader.inspect(file);
      expect(
        {for (final t in preview.file.schemas.values) t.name},
        {'org.example.Pet', 'org.example.CatFields'},
      );

      // The reader keeps the description, and sends it on with the extension
      // in a record of its own, although it has no reader of the type.
      await reader.apply(
        preview,
        acceptSender: true,
        onRecord: (_) async {},
        currentValue: (_, _) async => null,
      );
      final onward = await reader.writeFile([
        OutgoingRecord(
          newRecordId(),
          pet,
          petWith([
            {
              'name': 'org.example.CatFields',
              'data': data(catFields, {'fur': 'red'}),
            },
          ]),
        ),
      ], receiver: c.public);
      final third = await AxtNode.open(
        store: MemoryStore(),
        signingSeed: c.seed,
        manifest: manifest('C'),
      );
      expect(
        {
          for (final t in (await third.inspect(onward)).file.schemas.values)
            t.name,
        },
        {'org.example.Pet', 'org.example.CatFields'},
      );
    },
  );

  test(
    'an extension of a type not known goes without its description',
    () async {
      final writer = await AxtNode.open(
        store: MemoryStore(),
        signingSeed: a.seed,
        manifest: manifest('A'),
        readers: [pet],
      );
      final file = await writer.writeFile([
        OutgoingRecord(
          newRecordId(),
          pet,
          petWith([
            {
              'name': 'org.example.CatFields',
              'data': data(catFields, {'fur': 'black'}),
            },
          ]),
        ),
      ]);
      final reader = await AxtNode.open(
        store: MemoryStore(),
        signingSeed: b.seed,
        manifest: manifest('B'),
      );
      expect(
        {
          for (final t in (await reader.inspect(file)).file.schemas.values)
            t.name,
        },
        {'org.example.Pet'},
      );
    },
  );
}
