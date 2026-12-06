import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:axt_protocol/src/conformance_adapter.dart' show answer;
import 'package:axt_protocol/src/local_frames.dart';
import 'package:test/test.dart';

import 'key_fixtures.dart';

void main() {
  final vectors =
      (jsonDecode(File('test/vectors/local.json').readAsStringSync())
              as Map<String, Object?>)['vectors']!
          as List<Object?>;
  for (final vector in vectors.cast<Map<String, Object?>>()) {
    test(vector['id'], () async {
      final reply = await answer({
        'id': vector['id'],
        'op': vector['op'],
        'input': vector['input'],
      });
      final output = reply['output']! as Map<String, Object?>;
      final expected = vector['expected']! as Map<String, Object?>;
      if (expected['steps'] case final List<Object?> steps) {
        final got = output['steps']! as List<Object?>;
        expect(got, hasLength(steps.length));
        for (var i = 0; i < steps.length; i++) {
          if (steps[i] case {'one_of': final List<Object?> any}) {
            expect(any, contains(got[i]));
          } else {
            expect(got[i], steps[i]);
          }
        }
      } else {
        expect(output, expected);
      }
    });
  }

  test('frames arrive in pieces of any size', () async {
    final client = await TestKey.named('frames client');
    final hash = List.filled(32, 7);
    final bytes = [
      ...await helloFrame(client.seed, ConnectionRole.client, hash),
      ...frame(FrameType.ping, const []),
      ...frame(FrameType.ping, const []),
    ];
    final session = ConnectionSession(
      role: ConnectionRole.server,
      certificateSha256: hash,
    );
    final steps = <ConnectionStep>[];
    for (var i = 0; i < bytes.length; i += 3) {
      steps.addAll(
        await session.receive(
          bytes.sublist(i, i + 3 > bytes.length ? bytes.length : i + 3),
        ),
      );
    }
    expect(steps.map((s) => s.runtimeType), [Opened, Pinged, Pinged]);
    expect((steps.first as Opened).key, client.public);
    expect(session.key, client.public);
    expect(session.end(), isEmpty);
    expect(ConnectionRole.server.other, ConnectionRole.client);
  });

  test('after closing, nothing more is processed', () async {
    final session = ConnectionSession(
      role: ConnectionRole.server,
      certificateSha256: List.filled(32, 0),
    );
    final steps = await session.receive(frame(FrameType.ping, const []));
    expect((steps.single as Closed).reason, 'a frame before the HELLO');
    expect(await session.receive(frame(FrameType.ping, const [])), isEmpty);
    expect(session.end(), isEmpty);
    expect(
      ConnectionSession(
        role: ConnectionRole.server,
        certificateSha256: const [],
      ).end(),
      isEmpty,
    );
    final cut = ConnectionSession(
      role: ConnectionRole.server,
      certificateSha256: const [],
    );
    await cut.receive(Uint8List.fromList([1, 0]));
    expect(cut.end().single, isA<Closed>());
  });
}
