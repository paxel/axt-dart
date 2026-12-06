import 'dart:async';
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
}
