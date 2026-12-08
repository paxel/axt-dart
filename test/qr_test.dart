import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:axt_protocol/axt_protocol.dart';
import 'package:axt_protocol/src/conformance_adapter.dart' show answer;
import 'package:test/test.dart';

import 'key_fixtures.dart';

Uint8List unhex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

Matcher rejects(ErrorCode code) =>
    throwsA(isA<AxtException>().having((e) => e.code, 'code', code));

void main() {
  final vectors =
      (jsonDecode(File('test/vectors/qr.json').readAsStringSync())
              as Map<String, Object?>)['vectors']!
          as List<Object?>;
  for (final vector in vectors.cast<Map<String, Object?>>()) {
    test(vector['id'], () async {
      final reply = await answer({
        'id': vector['id'],
        'op': vector['op'],
        'input': vector['input'],
      });
      final expected = vector['expected']! as Map<String, Object?>;
      final output = reply['output']! as Map<String, Object?>;
      if (expected['reject'] case final Map<String, Object?> reject) {
        expect((output['reject']! as Map)['error'], reject['error']);
      } else {
        expect(output, expected);
      }
    });
  }

  final key = unhex(
    'da9e54c9aa2db43244df99889d9138c1ca7175d4ca0908168f63530e4a7dedb7',
  );

  test('a payload goes to its text and back', () async {
    final payload = QrPayload(
      signingKey: key,
      local: QrLocal([
        Uint8List.fromList([192, 168, 1, 20]),
      ], 47312),
      join: true,
    );
    final text = await payload.text();
    expect(text, startsWith('AXT:'));
    final back = await QrPayload.parse(text.toLowerCase());
    expect(back.signingKey, key);
    expect(back.local!.addresses.single, [192, 168, 1, 20]);
    expect(back.local!.port, 47312);
    expect(back.relay, isNull);
    expect(back.join, isTrue);
  });

  test('a payload that breaks a rule has no text', () async {
    final local = QrLocal([Uint8List(4)], 1);
    final relay = QrRelay('https://relay.example/', Uint8List(32));
    for (final payload in [
      QrPayload(signingKey: Uint8List(31)),
      QrPayload(signingKey: key, relay: relay),
      QrPayload(signingKey: key, encryptionKey: Uint8List(31), relay: relay),
      QrPayload(signingKey: key, local: QrLocal([], 1)),
      QrPayload(signingKey: key, local: QrLocal([Uint8List(4)], 0)),
      QrPayload(
        signingKey: key,
        encryptionKey: unhex(
          '34fa7e71770d8d94c76001ac8d575609f005981f80c115bb7a8fe312687ea40b',
        ),
        relay: QrRelay('https://relay.example/', Uint8List(31)),
      ),
      QrPayload(signingKey: key),
    ].take(6)) {
      await expectLater(payload.text(), rejects(ErrorCode.qrInvalid));
    }
    expect(await QrPayload(signingKey: key, local: local).text(), isNotEmpty);
  });

  test('texts that are no code', () async {
    for (final text in ['AX', 'AXT:', 'AXT:A', 'AXT:AA']) {
      await expectLater(
        QrPayload.parse(text),
        rejects(
          text == 'AXT:AA'
              ? ErrorCode.qrVersionUnsupported
              : ErrorCode.qrInvalid,
        ),
      );
    }
  });

  test('a payload with a relay goes through its text and back', () async {
    final signing = await TestKey.named('qr relay');
    final payload = QrPayload(
      signingKey: signing.public,
      encryptionKey: Uint8List(32)..[0] = 9,
      relay: QrRelay('https://relay.example/', Uint8List(32)..[0] = 1),
    );
    final back = await QrPayload.parse(await payload.text());
    expect(back.relay!.url, 'https://relay.example/');
    expect(back.relay!.mailbox, payload.relay!.mailbox);
  });

  test('a code with a loopback address is a same-phone text', () {
    QrPayload code(List<List<int>> addresses) => QrPayload(
      signingKey: key,
      local: QrLocal([for (final a in addresses) Uint8List.fromList(a)], 51734),
    );
    final v6 = List.filled(16, 0);
    List<int> mapped(List<int> v4) => [...List.filled(10, 0), 255, 255, ...v4];
    expect(QrPayload(signingKey: key).samePhone, isFalse);
    expect(
      code([
        [127, 0, 0, 1],
      ]).samePhone,
      isTrue,
    );
    expect(
      code([
        [127, 9, 8, 7],
      ]).samePhone,
      isTrue,
    );
    expect(
      code([
        [...v6.take(15), 1],
      ]).samePhone,
      isTrue,
    );
    expect(
      code([
        mapped([127, 0, 0, 1]),
      ]).samePhone,
      isTrue,
    );
    expect(
      code([
        [192, 168, 1, 20],
        [127, 0, 0, 1],
      ]).samePhone,
      isTrue,
    );
    expect(
      code([
        [192, 168, 1, 20],
      ]).samePhone,
      isFalse,
    );
    expect(
      code([
        [128, 0, 0, 1],
      ]).samePhone,
      isFalse,
    );
    expect(code([v6]).samePhone, isFalse);
    expect(
      code([
        [...v6.take(15), 2],
      ]).samePhone,
      isFalse,
    );
    expect(
      code([
        [...v6.take(14), 1, 1],
      ]).samePhone,
      isFalse,
    );
    expect(
      code([
        mapped([10, 0, 0, 1]),
      ]).samePhone,
      isFalse,
    );
    expect(
      code([
        [...v6.take(10), 0, 255, 127, 0, 0, 1],
      ]).samePhone,
      isFalse,
    );
    expect(
      code([
        [1, ...v6.take(14), 1],
      ]).samePhone,
      isFalse,
    );
  });
}
