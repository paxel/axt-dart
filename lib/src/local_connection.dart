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
    this._openBy,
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
    final chosen = times ?? ConnectionTimes.standard();
    Object? failure;
    for (final address in addresses) {
      // The time to open runs from the start of the TCP connection, the TLS
      // handshake included (section 4.6).
      final openBy = DateTime.now().add(chosen.open);
      try {
        // dart:io sends the address as Server Name Indication; it cannot
        // send none. The client takes the certificate as it comes; only its
        // hash matters (section 4.3).
        final tcp = await RawSocket.connect(
          address,
          port,
          timeout: chosen.open,
        );
        final RawSecureSocket socket;
        try {
          socket = await RawSecureSocket.secure(
            tcp,
            context: context,
            onBadCertificate: (_) => true, // NOSONAR: AXT transports.md 4.3
          ).timeout(openBy.difference(DateTime.now()));
        } on Object {
          // Closing the TCP connection also ends a stalled handshake.
          unawaited(tcp.close().then((_) {}, onError: (_) {}));
          rethrow;
        }
        final certificate = socket.peerCertificate;
        final connection = LocalConnection._(
          _Tls(socket),
          ConnectionRole.client,
          certificate == null ? const [] : _sha256(certificate.der),
          expectedKey,
          seed,
          chosen,
          openBy,
        );
        connection._start();
        return connection;
      } on SocketException catch (e) {
        failure = e;
      } on TlsException catch (e) {
        failure = e;
      } on TimeoutException catch (e) {
        failure = e;
      }
    }
    throw SocketException('no address answered: $failure');
  }

  final _Tls _socket;

  /// This end's role.
  final ConnectionRole role;

  final List<int> _certificateSha256;
  final List<int> _seed;
  final ConnectionTimes _times;
  final DateTime _openBy;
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
    _openTimer = Timer(
      _openBy.difference(DateTime.now()),
      () => _end('not open in time'),
    );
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
      onError: (e) => _end('$e'),
    );
    unawaited(_sendHello());
  }

  Future<void> _sendHello() async {
    try {
      _write(await helloFrame(_seed, role, _certificateSha256));
    } on Object catch (e) {
      _end('the HELLO could not be sent: $e');
    }
  }

  Future<void> _received(Uint8List bytes) async {
    if (_ended) return;
    _idleTimer?.cancel();
    _idleTimer = Timer(_times.idle, () => _end('nothing received in time'));
    final List<ConnectionStep> steps;
    try {
      steps = await _session.receive(bytes);
    } on Object catch (e) {
      _end('a frame could not be read: $e');
      return;
    }
    for (final step in steps) {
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
    _socket.close();
    _events
      ..add(LocalClosed(reason))
      ..close();
  }
}

/// A server that listens while the app shows its code or advertises
/// itself, with a certificate made for this time of listening.
final class LocalListener {
  LocalListener._(this._servers, this.certificate);

  /// Listens on [address] and [port] (0: a port of the system's choice),
  /// and on each of [alsoOn] at the same port, with the signing key [seed].
  /// An address of [alsoOn] that cannot be bound, such as `::1` on a
  /// system without IPv6, is left out of [addresses].
  static Future<LocalListener> bind({
    required InternetAddress address,
    required List<int> seed,
    int port = 0,
    List<InternetAddress> alsoOn = const [],
    ConnectionTimes? times,
  }) async {
    final certificate = ServerCertificate.generate();
    // A new context for each connection: a session ticket of one cannot be
    // opened by the next, so no session is resumed (section 4.3).
    SecurityContext context() => SecurityContext(withTrustedRoots: false)
      ..minimumTlsProtocolVersion = TlsProtocolVersion.tls1_3
      ..useCertificateChainBytes(certificate.certificatePem)
      ..usePrivateKeyBytes(certificate.privateKeyPem)
      ..setAlpnProtocols(const [alpnProtocol], true);
    final chosen = times ?? ConnectionTimes.standard();
    // Plain TCP servers, so that the time to open runs from the TCP
    // connection, the TLS handshake included (section 4.6).
    final first = await RawServerSocket.bind(address, port);
    final servers = [first];
    for (final other in alsoOn) {
      try {
        servers.add(await RawServerSocket.bind(other, first.port));
      } on SocketException {
        continue;
      }
    }
    final listener = LocalListener._(servers, certificate);
    var open = servers.length;
    for (final server in servers) {
      server.listen(
        (tcp) async {
          final openBy = DateTime.now().add(chosen.open);
          final RawSecureSocket socket;
          try {
            socket = await RawSecureSocket.secureServer(
              tcp,
              context(),
            ).timeout(chosen.open);
          } on Object {
            // Closing the TCP connection also ends a stalled handshake.
            unawaited(tcp.close().then((_) {}, onError: (_) {}));
            return;
          }
          if (listener._connections.isClosed) {
            unawaited(socket.close().then((_) {}, onError: (_) {}));
            return;
          }
          final connection = LocalConnection._(
            _Tls(socket),
            ConnectionRole.server,
            certificate.sha256,
            null,
            seed,
            chosen,
            openBy,
          );
          connection._start();
          listener._connections.add(connection);
        },
        onError: (_) {},
        onDone: () {
          if (--open == 0) listener._connections.close();
        },
      );
    }
    return listener;
  }

  final List<RawServerSocket> _servers;

  /// The certificate of this time of listening; its key is never stored.
  final ServerCertificate certificate;

  final StreamController<LocalConnection> _connections = StreamController();

  /// The port it listens on.
  int get port => _servers.first.port;

  /// The addresses it listens on, in the order they were given.
  List<InternetAddress> get addresses => [
    for (final server in _servers) server.address,
  ];

  /// The connections of clients, each started.
  Stream<LocalConnection> get connections => _connections.stream;

  /// Stops listening; open connections stay.
  Future<void> close() async {
    for (final server in _servers) {
      await server.close();
    }
  }
}

List<int> _sha256(List<int> der) => crypto.sha256.convert(der).bytes;

/// A TLS connection as a stream of bytes, over a [RawSecureSocket], which
/// unlike a [SecureSocket] can be closed while its handshake stalls.
final class _Tls {
  _Tls(this._raw);

  final RawSecureSocket _raw;
  final List<Uint8List> _pending = [];
  int _offset = 0;
  bool _closing = false;
  bool _closed = false;

  String? get selectedProtocol => _raw.selectedProtocol;

  void listen(
    void Function(Uint8List bytes) onData, {
    required void Function() onDone,
    required void Function(Object error) onError,
  }) {
    var done = false;
    void finish() {
      if (done) return;
      done = true;
      onDone();
    }

    _raw.listen(
      (event) {
        if (event == RawSocketEvent.read) {
          final bytes = _raw.read();
          if (bytes != null) onData(bytes);
        } else if (event == RawSocketEvent.write) {
          _flush();
        } else if (event == RawSocketEvent.readClosed) {
          // A socket that closes whole ends its stream: onDone.
          finish();
        }
      },
      onError: (Object e) {
        done = true;
        onError(e);
      },
      onDone: finish,
      cancelOnError: true,
    );
  }

  void add(List<int> bytes) {
    if (_closing) return;
    _pending.add(Uint8List.fromList(bytes));
    _flush();
  }

  void _flush() {
    try {
      while (_pending.isNotEmpty) {
        final head = _pending.first;
        _offset += _raw.write(head, _offset);
        if (_offset < head.length) {
          _raw.writeEventsEnabled = true;
          return;
        }
        _pending.removeAt(0);
        _offset = 0;
      }
    } on Object {
      _pending.clear();
    }
    if (_closing) _shut();
  }

  /// Closes after the bytes already added are written.
  void close() {
    _closing = true;
    if (_pending.isEmpty) _shut();
  }

  void _shut() {
    if (_closed) return;
    _closed = true;
    unawaited(_raw.close().then((_) {}, onError: (_) {}));
  }
}
