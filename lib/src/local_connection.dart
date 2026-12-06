/// A connection on the local network as the library runs it: TCP, TLS 1.3
/// with ALPN `axt/1`, the server's own certificate, the `HELLO` frames,
/// `PING`, the timeouts and the closing (AXT `spec/transports.md`,
/// sections 4.1 and 4.3 to 4.6). The app hands in the addresses.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'certificate.dart';
import 'limits.dart';
import 'local_frames.dart';

/// The protocol id of section 4.3, offered and selected in ALPN.
const String alpnProtocol = 'axt/1';

/// The times of section 4.6.
final class ConnectionTimes {
  const ConnectionTimes({
    required this.open,
    required this.ping,
    required this.idle,
  });

  /// The times of the specification's limits.
  factory ConnectionTimes.standard() => ConnectionTimes(
    open: Duration(seconds: limit('transports.open_wait')),
    ping: Duration(seconds: limit('transports.ping_interval')),
    idle: Duration(seconds: limit('transports.idle_wait')),
  );

  /// How long a connection may take to open.
  final Duration open;

  /// After how long without a sent frame a `PING` goes out.
  final Duration ping;

  /// After how long without a received frame the connection is closed.
  final Duration idle;
}

/// What happens in a connection.
sealed class LocalEvent {
  const LocalEvent();
}

/// Both `HELLO` frames are verified; [key] is the connection key.
final class LocalOpened extends LocalEvent {
  const LocalOpened(this.key);
  final Uint8List key;
}

/// A message of the other end.
final class LocalMessage extends LocalEvent {
  const LocalMessage(this.message);
  final Uint8List message;
}

/// A message above the limit was discarded; the protocol reports it with
/// `TOO_LARGE` and [hash].
final class LocalTooLarge extends LocalEvent {
  const LocalTooLarge(this.hash);
  final Uint8List hash;
}

/// The connection ended; the stream of events ends after it.
final class LocalClosed extends LocalEvent {
  const LocalClosed(this.reason);
  final String reason;
}

/// One connection, of either role.
final class LocalConnection {
  LocalConnection._(
    this._socket,
    this.role,
    List<int> certificateSha256,
    List<int>? expectedKey,
    this._seed,
    this._times,
  ) : _session = ConnectionSession(
        role: role,
        certificateSha256: certificateSha256,
        expectedKey: expectedKey,
      ),
      _certificateSha256 = certificateSha256;

  /// Connects as the client to the first of [addresses] that answers on
  /// [port], with the signing key [seed]; [expectedKey] is the
  /// `signing_key` of a scanned code, which the server's `HELLO` must carry.
  ///
  /// Throws [SocketException] when no address answers.
  static Future<LocalConnection> connect({
    required List<InternetAddress> addresses,
    required int port,
    required List<int> seed,
    List<int>? expectedKey,
    ConnectionTimes? times,
  }) async {
    // ALPN is set on the context: the argument supportedProtocols alone
    // selects no protocol in dart:io.
    final context = SecurityContext(withTrustedRoots: false)
      ..minimumTlsProtocolVersion = TlsProtocolVersion.tls1_3
      ..setAlpnProtocols(const [alpnProtocol], false);
    Object? failure;
    for (final address in addresses) {
      try {
        // An IP address: no Server Name Indication is sent. The client takes
        // the certificate as it comes; only its hash matters (section 4.3).
        final socket = await SecureSocket.connect(
          address,
          port,
          context: context,
          supportedProtocols: const [alpnProtocol],
          onBadCertificate: (_) => true,
          timeout: (times ?? ConnectionTimes.standard()).open,
        );
        final certificate = socket.peerCertificate;
        final connection = LocalConnection._(
          socket,
          ConnectionRole.client,
          certificate == null ? const [] : _sha256(certificate.der),
          expectedKey,
          seed,
          times ?? ConnectionTimes.standard(),
        );
        connection._start();
        return connection;
      } on SocketException catch (e) {
        failure = e;
      } on HandshakeException catch (e) {
        failure = e;
      }
    }
    throw SocketException('no address answered: $failure');
  }

  final SecureSocket _socket;

  /// This end's role.
  final ConnectionRole role;

  final List<int> _certificateSha256;
  final List<int> _seed;
  final ConnectionTimes _times;
  final ConnectionSession _session;
  final StreamController<LocalEvent> _events = StreamController();
  Timer? _openTimer, _pingTimer, _idleTimer;
  Future<void> _reading = Future.value();
  bool _ended = false;

  /// What happens in the connection, until [LocalClosed].
  Stream<LocalEvent> get events => _events.stream;

  /// The connection key, once the connection is open.
  Uint8List? get key => _session.key;

  void _start() {
    if (_socket.selectedProtocol != alpnProtocol) {
      _end('$alpnProtocol was not selected');
      return;
    }
    _openTimer = Timer(_times.open, () => _end('not open in time'));
    _idleTimer = Timer(_times.idle, () => _end('nothing received in time'));
    // The pieces are taken one after the other: the session verifies a
    // HELLO asynchronously, and the next piece waits for it.
    _socket.listen(
      (bytes) => _reading = _reading.then((_) => _received(bytes)),
      onDone: () => _reading = _reading.then((_) {
        for (final step in _session.end()) {
          if (step is Closed) _end(step.reason);
        }
        _end('the other end closed the connection');
      }),
      onError: (Object e) => _end('$e'),
    );
    unawaited(_sendHello());
  }

  Future<void> _sendHello() async {
    _write(await helloFrame(_seed, role, _certificateSha256));
  }

  Future<void> _received(Uint8List bytes) async {
    if (_ended) return;
    _idleTimer?.cancel();
    _idleTimer = Timer(_times.idle, () => _end('nothing received in time'));
    for (final step in await _session.receive(bytes)) {
      switch (step) {
        case Opened(:final key) when !_ended:
          _openTimer?.cancel();
          _events.add(LocalOpened(key));
        case MessageTaken(:final message) when !_ended:
          _events.add(LocalMessage(message));
        case TooLarge(:final hash) when !_ended:
          _events.add(LocalTooLarge(hash));
        case Opened() || MessageTaken() || TooLarge() || Pinged():
          break;
        case Closed(:final reason):
          _end(reason);
      }
    }
  }

  void _write(List<int> frameBytes) {
    if (_ended) return;
    _socket.add(frameBytes);
    _pingTimer?.cancel();
    _pingTimer = Timer(
      _times.ping,
      () => _write(frame(FrameType.ping, const [])),
    );
  }

  /// Sends [message] in a `MESSAGE` frame.
  ///
  /// Throws [StateError] before the connection is open, or after it ended.
  void send(Uint8List message) {
    if (_session.key == null || _ended) {
      throw StateError('the connection is not open');
    }
    _write(frame(FrameType.message, message));
  }

  /// Closes the connection with `close_notify`.
  Future<void> close() async => _end('closed by this end');

  void _end(String reason) {
    if (_ended) return;
    _ended = true;
    _openTimer?.cancel();
    _pingTimer?.cancel();
    _idleTimer?.cancel();
    // close() sends the TLS alert close_notify before closing TCP.
    unawaited(_socket.close().then((_) {}, onError: (_) {}));
    _events
      ..add(LocalClosed(reason))
      ..close();
  }
}

/// A server that listens while the app shows its code or advertises
/// itself, with a certificate made for this time of listening.
final class LocalListener {
  LocalListener._(this._server, this.certificate);

  /// Listens on [address] and [port] (0: a port of the system's choice),
  /// with the signing key [seed].
  static Future<LocalListener> bind({
    required InternetAddress address,
    required List<int> seed,
    int port = 0,
    ConnectionTimes? times,
  }) async {
    final certificate = ServerCertificate.generate();
    final context = SecurityContext(withTrustedRoots: false)
      ..minimumTlsProtocolVersion = TlsProtocolVersion.tls1_3
      ..useCertificateChainBytes(certificate.certificatePem)
      ..usePrivateKeyBytes(certificate.privateKeyPem)
      ..setAlpnProtocols(const [alpnProtocol], true);
    final server = await SecureServerSocket.bind(
      address,
      port,
      context,
      supportedProtocols: const [alpnProtocol],
    );
    final listener = LocalListener._(server, certificate);
    server.listen(
      (socket) {
        final connection = LocalConnection._(
          socket,
          ConnectionRole.server,
          certificate.sha256,
          null,
          seed,
          times ?? ConnectionTimes.standard(),
        );
        connection._start();
        listener._connections.add(connection);
      },
      onError: (_) {},
      onDone: listener._connections.close,
    );
    return listener;
  }

  final SecureServerSocket _server;

  /// The certificate of this time of listening; its key is never stored.
  final ServerCertificate certificate;

  final StreamController<LocalConnection> _connections = StreamController();

  /// The port it listens on.
  int get port => _server.port;

  /// The connections of clients, each started.
  Stream<LocalConnection> get connections => _connections.stream;

  /// Stops listening; open connections stay.
  Future<void> close() => _server.close();
}

List<int> _sha256(List<int> der) => crypto.sha256.convert(der).bytes;
