import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:axt_protocol/src/certificate.dart';
import 'package:axt_protocol/src/local_connection.dart';
import 'package:test/test.dart';

import 'key_fixtures.dart';

void main() {
  late TestKey server, client, other;
  setUpAll(() async {
    server = await TestKey.named('local server');
    client = await TestKey.named('local client');
    other = await TestKey.named('local other');
  });

  final loopback = InternetAddress.loopbackIPv4;

  Future<LocalListener> listen({ConnectionTimes? times}) =>
      LocalListener.bind(address: loopback, seed: server.seed, times: times);

  test('a listener on several addresses takes clients on each at one '
      'port, and leaves out an address it cannot bind', () async {
    final listener = await LocalListener.bind(
      address: loopback,
      alsoOn: [InternetAddress.loopbackIPv6, InternetAddress('192.0.2.1')],
      seed: server.seed,
    );
    expect(listener.addresses.first, loopback);
    expect(
      listener.addresses.map((a) => a.address),
      isNot(contains('192.0.2.1')),
    );
    final connections = StreamIterator(listener.connections);
    for (final address in listener.addresses) {
      final near = await LocalConnection.connect(
        addresses: [address],
        port: listener.port,
        seed: client.seed,
        expectedKey: server.public,
      );
      expect(await connections.moveNext(), isTrue);
      final far = connections.current;
      expect((await near.events.first as LocalOpened).key, server.public);
      await near.close();
      await far.close();
    }
    await listener.close();
    await expectLater(
      LocalConnection.connect(
        addresses: [loopback],
        port: listener.port,
        seed: client.seed,
        expectedKey: server.public,
      ),
      throwsA(isA<SocketException>()),
    );
  });

  test('both ends open, a message goes over, and the close arrives', () async {
    final listener = await listen();
    final accepted = listener.connections.first;
    final near = await LocalConnection.connect(
      addresses: [loopback],
      port: listener.port,
      seed: client.seed,
      expectedKey: server.public,
    );
    final far = await accepted;
    final nearEvents = StreamIterator(near.events);
    final farEvents = StreamIterator(far.events);

    expect(await nearEvents.moveNext(), isTrue);
    expect((nearEvents.current as LocalOpened).key, server.public);
    expect(await farEvents.moveNext(), isTrue);
    expect((farEvents.current as LocalOpened).key, client.public);

    final message = await deviceAdd(client, other);
    near.send(message);
    expect(await farEvents.moveNext(), isTrue);
    expect((farEvents.current as LocalMessage).message, message);

    // Larger than what one write takes, so the rest waits for the socket.
    final large = Uint8List(600000)..fillRange(0, 600000, 7);
    near.send(large);
    expect(await farEvents.moveNext(), isTrue);
    expect((farEvents.current as LocalMessage).message, large);

    await near.close();
    expect(await farEvents.moveNext(), isTrue);
    expect(farEvents.current, isA<LocalClosed>());
    expect(await farEvents.moveNext(), isFalse);
    expect(() => near.send(message), throwsStateError);
    await listener.close();
  });

  test('a client closes when the server is not the key of the code', () async {
    final listener = await listen();
    final near = await LocalConnection.connect(
      addresses: [loopback],
      port: listener.port,
      seed: client.seed,
      expectedKey: other.public,
    );
    final events = await near.events.toList();
    expect(events.single, isA<LocalClosed>());
    expect(near.key, isNull);
    await listener.close();
  });

  test('an address that does not answer is skipped', () async {
    final listener = await listen();
    final unused = await ServerSocket.bind(loopback, 0);
    final closedPort = unused.port;
    await unused.close();
    final near = await LocalConnection.connect(
      addresses: [InternetAddress('127.0.0.2'), loopback],
      port: listener.port,
      seed: client.seed,
    );
    expect((await near.events.first as LocalOpened).key, server.public);
    await near.close();
    await expectLater(
      LocalConnection.connect(
        addresses: [loopback],
        port: closedPort,
        seed: client.seed,
      ),
      throwsA(isA<SocketException>()),
    );
    await listener.close();
  });

  test('the server closes a connection that does not open in time', () async {
    final listener = await listen(
      times: const ConnectionTimes(
        open: Duration(milliseconds: 300),
        ping: Duration(seconds: 30),
        idle: Duration(seconds: 90),
      ),
    );
    final accepted = listener.connections.first;
    // A TLS client that never sends its HELLO.
    final silent = await SecureSocket.connect(
      loopback,
      listener.port,
      context: SecurityContext(withTrustedRoots: false)
        ..setAlpnProtocols(const ['axt/1'], false),
      onBadCertificate: (_) => true, // NOSONAR: AXT transports.md 4.3
    );
    silent.listen((_) {}, onError: (_) {});
    final far = await accepted;
    final closed = await far.events.last as LocalClosed;
    expect(closed.reason, 'not open in time');
    silent.destroy();
    await listener.close();
  });

  test('the server drops a TCP connection whose handshake stalls', () async {
    final listener = await listen(
      times: const ConnectionTimes(
        open: Duration(milliseconds: 300),
        ping: Duration(seconds: 30),
        idle: Duration(seconds: 90),
      ),
    );
    final tcp = await Socket.connect(loopback, listener.port);
    final ended = Completer<void>();
    tcp.listen((_) {}, onDone: ended.complete, onError: (_) {});
    await ended.future.timeout(const Duration(seconds: 5));
    tcp.destroy();
    await listener.close();
  });

  test('PING frames keep an idle connection open', () async {
    const times = ConnectionTimes(
      open: Duration(seconds: 10),
      ping: Duration(milliseconds: 100),
      idle: Duration(milliseconds: 400),
    );
    final listener = await listen(times: times);
    final accepted = listener.connections.first;
    final near = await LocalConnection.connect(
      addresses: [loopback],
      port: listener.port,
      seed: client.seed,
      times: times,
    );
    final far = await accepted;
    final nearEvents = <LocalEvent>[];
    near.events.listen(nearEvents.add);
    await Future<void>.delayed(const Duration(milliseconds: 1200));
    expect(nearEvents.single, isA<LocalOpened>());
    expect(far.key, client.public);
    await near.close();
    await listener.close();
  });

  group('a connection that cannot open', () {
    const times = ConnectionTimes(
      open: Duration(milliseconds: 500),
      ping: Duration(seconds: 30),
      idle: Duration(seconds: 90),
    );

    test('a server that never answers the handshake', () async {
      final server = await ServerSocket.bind(loopback, 0);
      final held = <Socket>[];
      server.listen(held.add);
      await expectLater(
        LocalConnection.connect(
          addresses: [loopback],
          port: server.port,
          seed: client.seed,
          times: times,
        ),
        throwsA(isA<SocketException>()),
      );
      for (final s in held) {
        s.destroy();
      }
      await server.close();
    });

    test('a server that does not speak TLS', () async {
      final server = await ServerSocket.bind(loopback, 0);
      server.listen((socket) {
        socket
          ..add(List.filled(64, 0x41))
          ..destroy();
      });
      await expectLater(
        LocalConnection.connect(
          addresses: [loopback],
          port: server.port,
          seed: client.seed,
          times: times,
        ),
        throwsA(isA<SocketException>()),
      );
      await server.close();
    });

    test('a TLS server without the protocol axt/1', () async {
      final certificate = ServerCertificate.generate();
      final context = SecurityContext(withTrustedRoots: false)
        ..useCertificateChainBytes(certificate.certificatePem)
        ..usePrivateKeyBytes(certificate.privateKeyPem);
      final server = await SecureServerSocket.bind(loopback, 0, context);
      server.listen((_) {}, onError: (_) {});
      final connection = await LocalConnection.connect(
        addresses: [loopback],
        port: server.port,
        seed: client.seed,
        times: times,
      );
      final events = await connection.events.toList();
      expect(events.single, isA<LocalClosed>());
      expect(
        (events.single as LocalClosed).reason,
        contains('was not selected'),
      );
      await server.close();
    });
  });

  test('a connection that ends in the middle of a frame is closed', () async {
    final listener = await listen();
    final accepted = listener.connections.first;
    final context = SecurityContext(withTrustedRoots: false)
      ..setAlpnProtocols(const [alpnProtocol], false);
    final socket = await SecureSocket.connect(
      loopback,
      listener.port,
      context: context,
      onBadCertificate: (_) => true, // NOSONAR: AXT transports.md 4.3
    );
    final far = await accepted;
    final events = far.events.toList();
    socket.add(const [1, 0, 0]);
    await socket.flush();
    await socket.close();
    final ended = await events;
    expect(ended.last, isA<LocalClosed>());
    expect(ended.whereType<LocalOpened>(), isEmpty);
    await listener.close();
  });

  test('a handshake that ends after the listener closed is closed', () async {
    final listener = await listen();
    final tcp = await RawSocket.connect(loopback, listener.port);
    // The listener takes the TCP connection before it closes.
    await Future<void>.delayed(const Duration(milliseconds: 100));
    await listener.close();
    final context = SecurityContext(withTrustedRoots: false)
      ..setAlpnProtocols(const [alpnProtocol], false);
    final socket = await RawSecureSocket.secure(
      tcp,
      context: context,
      onBadCertificate: (_) => true, // NOSONAR: AXT transports.md 4.3
    );
    final closed = Completer<void>();
    socket.listen(
      (event) {
        if (event == RawSocketEvent.read) socket.read();
        if (event == RawSocketEvent.readClosed && !closed.isCompleted) {
          closed.complete();
        }
      },
      onDone: () {
        if (!closed.isCompleted) closed.complete();
      },
    );
    await closed.future.timeout(const Duration(seconds: 10));
    await socket.close();
  });

  group('no TLS session is resumed (transports.md, section 4.3)', () {
    late Directory dir;
    setUp(() async => dir = await Directory.systemTemp.createTemp('resume'));
    tearDown(() => dir.delete(recursive: true));

    /// Starts python3 with [script] and [args]; null where it is missing.
    Future<Process?> python(String script, List<String> args) async {
      final file = File('${dir.path}/peer.py')..writeAsStringSync(script);
      try {
        return await Process.start('python3', [file.path, ...args]);
      } on ProcessException {
        return null;
      }
    }

    const common = '''
import socket, ssl, sys
def context(side):
    ctx = ssl.SSLContext(side)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['axt/1'])
    return ctx
def drain(s):
    s.settimeout(1)
    try:
        s.recv(1)
    except Exception:
        pass
''';

    test(
      'as the server, the node resumes no session a client offers',
      () async {
        final listener = await listen();
        final ends = <LocalConnection>[];
        listener.connections.listen(ends.add);
        final peer = await python(
          '''
$common
ctx = context(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
def once(session):
    raw = socket.create_connection(('127.0.0.1', int(sys.argv[1])))
    s = ctx.wrap_socket(raw, session=session)
    drain(s)
    out = (s.session, s.session_reused)
    s.close()
    return out
first, _ = once(None)
_, reused = once(first)
print('reused' if reused else 'fresh')
''',
          ['${listener.port}'],
        );
        if (peer == null) {
          markTestSkipped('no python3 here');
          await listener.close();
          return;
        }
        final out = await peer.stdout.transform(utf8.decoder).join();
        expect(await peer.exitCode, 0);
        expect(out.trim(), 'fresh');
        for (final end in ends) {
          await end.close();
        }
        await listener.close();
      },
    );

    test('as the client, the node offers no session to resume', () async {
      final key = '${dir.path}/key.pem';
      final cert = '${dir.path}/cert.pem';
      final ProcessResult made;
      try {
        made = await Process.run('openssl', [
          'req', '-x509', '-newkey', 'ec', //
          '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
          '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=axt',
        ]);
      } on ProcessException {
        markTestSkipped('no openssl here');
        return;
      }
      expect(made.exitCode, 0);
      final peer = await python(
        '''
$common
ctx = context(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
server = socket.socket()
server.bind(('127.0.0.1', 0))
server.listen()
print(server.getsockname()[1], flush=True)
for _ in range(2):
    raw, _ = server.accept()
    s = ctx.wrap_socket(raw, server_side=True)
    drain(s)
    print('reused' if s.session_reused else 'fresh', flush=True)
    s.close()
''',
        [cert, key],
      );
      if (peer == null) {
        markTestSkipped('no python3 here');
        return;
      }
      final lines = StreamIterator(
        peer.stdout.transform(utf8.decoder).transform(const LineSplitter()),
      );
      expect(await lines.moveNext(), isTrue);
      final port = int.parse(lines.current);
      final seen = <String>[];
      for (var i = 0; i < 2; i++) {
        final near = await LocalConnection.connect(
          addresses: [loopback],
          port: port,
          seed: client.seed,
        );
        expect(await lines.moveNext(), isTrue);
        seen.add(lines.current);
        await near.close();
      }
      expect(seen, ['fresh', 'fresh']);
      expect(await peer.exitCode, 0);
    });
  });
}
