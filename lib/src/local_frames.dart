/// The frames and the `HELLO` of a connection on the local network, and one
/// end's session over them after the TLS handshake (AXT
/// `spec/transports.md`, sections 4.4 to 4.6).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'ed25519.dart' as ed25519;
import 'envelope.dart';
import 'errors.dart';

/// The type of a frame.
enum FrameType {
  hello(1),
  message(2),
  ping(3);

  const FrameType(this.code);

  /// The type's byte.
  final int code;
}

/// The role of one end of a connection.
enum ConnectionRole {
  client(1),
  server(2);

  const ConnectionRole(this.code);

  /// The role's byte in the signed bytes of a `HELLO`.
  final int code;

  /// The other end's role.
  ConnectionRole get other => this == client ? server : client;
}

/// The length of a `HELLO`'s payload: a signing key and a signature.
const int helloLength = 96;

final Uint8List _helloPrefix = Uint8List.fromList([
  ...ascii.encode('AXT-v1 connection'),
  0,
]);

/// The bytes a `HELLO` of [role] signs over the SHA-256 [certificateSha256]
/// of the server's certificate (section 4.5).
Uint8List helloSignedBytes(ConnectionRole role, List<int> certificateSha256) =>
    Uint8List.fromList([..._helloPrefix, role.code, ...certificateSha256]);

/// A frame of [type] with [payload].
Uint8List frame(FrameType type, List<int> payload) {
  final out = Uint8List(5 + payload.length);
  out[0] = type.code;
  ByteData.sublistView(out).setUint32(1, payload.length);
  out.setRange(5, out.length, payload);
  return out;
}

/// The `HELLO` frame of the installation with the signing key [seed] in
/// [role], over the SHA-256 of the server's certificate.
Future<Uint8List> helloFrame(
  List<int> seed,
  ConnectionRole role,
  List<int> certificateSha256,
) async => frame(FrameType.hello, [
  ...await ed25519.publicKeyOf(seed),
  ...await ed25519.sign(seed, helloSignedBytes(role, certificateSha256)),
]);

/// What one end does with a frame of the other end.
sealed class ConnectionStep {
  const ConnectionStep();
}

/// The other end's `HELLO` is verified; the connection is open.
final class Opened extends ConnectionStep {
  const Opened(this.key);

  /// The connection key: the other end's signing key.
  final Uint8List key;
}

/// A `MESSAGE` is taken, for the protocol.
final class MessageTaken extends ConnectionStep {
  const MessageTaken(this.message);
  final Uint8List message;
}

/// A `PING`.
final class Pinged extends ConnectionStep {
  const Pinged();
}

/// A `MESSAGE` above the message limit was discarded; it is reported with
/// `TOO_LARGE` and [hash], the SHA-256 of its payload.
final class TooLarge extends ConnectionStep {
  const TooLarge(this.hash);
  final Uint8List hash;
}

/// This end closes the connection; no further frame is processed.
final class Closed extends ConnectionStep {
  const Closed(this.reason);
  final String reason;
}

/// One end of a connection after its TLS handshake: it reads the other
/// end's frames and says what it does with each (sections 4.4 to 4.6).
///
/// The bytes come in as they arrive, in pieces of any size; a `MESSAGE`
/// above the limit is never held in memory.
final class ConnectionSession {
  ConnectionSession({
    required this.role,
    required this.certificateSha256,
    this.expectedKey,
  });

  /// This end's role.
  final ConnectionRole role;

  /// The SHA-256 of the server's certificate, as this end sees it.
  final List<int> certificateSha256;

  /// The `signing_key` of a scanned code, which the server's `HELLO` must
  /// carry; for a client only.
  final List<int>? expectedKey;

  /// The connection key, once the connection is open.
  Uint8List? get key => _key;
  Uint8List? _key;

  bool _closed = false;

  /// Whether this end has closed the connection.
  bool get closed => _closed;

  final BytesBuilder _head = BytesBuilder();
  int? _type;
  int _length = 0;
  BytesBuilder? _payload;
  _DigestSink? _skipped;
  int _remaining = 0;

  /// The steps for [bytes] that the other end sent.
  Future<List<ConnectionStep>> receive(List<int> bytes) async {
    final steps = <ConnectionStep>[];
    var i = 0;
    while (i < bytes.length && !_closed) {
      if (_type == null) {
        final take = (5 - _head.length).clamp(0, bytes.length - i);
        _head.add(bytes.sublist(i, i + take));
        i += take;
        if (_head.length < 5) break;
        final head = _head.takeBytes();
        _type = head[0];
        _length = ByteData.sublistView(head).getUint32(1);
        _remaining = _length;
        final problem = _headProblem(_type!, _length);
        if (problem != null) {
          steps.add(_close(problem));
          break;
        }
        if (_length > maxMessageBytes) {
          _skipped = _DigestSink();
          _digestInput = crypto.sha256.startChunkedConversion(_skipped!);
        } else {
          _payload = BytesBuilder();
        }
      }
      final take = _remaining.clamp(0, bytes.length - i);
      final piece = bytes.sublist(i, i + take);
      i += take;
      _remaining -= take;
      if (_digestInput != null) {
        _digestInput!.add(piece);
      } else {
        _payload!.add(piece);
      }
      if (_remaining > 0) break;
      steps.add(await _complete());
    }
    return steps;
  }

  ByteConversionSink? _digestInput;

  /// The step for the end of the connection: a frame cut short is
  /// discarded.
  List<ConnectionStep> end() => _closed
      ? const []
      : [
          if (_type != null || _head.length > 0)
            _close('a frame cut short by the end of the connection'),
        ];

  String? _headProblem(int type, int length) {
    if (type < 1 || type > 3) return 'a frame of an unknown type';
    final isHello = type == FrameType.hello.code;
    if (_key == null && !isHello) return 'a frame before the HELLO';
    if (_key != null && isHello) return 'a second HELLO';
    if (isHello && length != helloLength) {
      return 'a HELLO whose length is not $helloLength';
    }
    if (type == FrameType.ping.code && length != 0) {
      return 'a PING with a payload';
    }
    if (type == FrameType.message.code && length == 0) {
      return 'an empty MESSAGE';
    }
    return null;
  }

  Future<ConnectionStep> _complete() async {
    final type = _type!;
    _type = null;
    if (_digestInput != null) {
      _digestInput!.close();
      _digestInput = null;
      final hash = Uint8List.fromList(_skipped!.value!.bytes);
      _skipped = null;
      return TooLarge(hash);
    }
    final payload = _payload!.takeBytes();
    _payload = null;
    if (type == FrameType.ping.code) return const Pinged();
    if (type == FrameType.hello.code) return _hello(payload);
    return _message(payload);
  }

  Future<ConnectionStep> _hello(Uint8List payload) async {
    final key = payload.sublist(0, 32);
    final signature = payload.sublist(32);
    final verified = await ed25519.verifyStrict(
      key,
      helloSignedBytes(role.other, certificateSha256),
      signature,
    );
    if (!verified) return _close('a HELLO that does not verify');
    final expected = expectedKey;
    if (expected != null && !_same(key, expected)) {
      return _close("a HELLO with another key than the code's");
    }
    _key = key;
    return Opened(key);
  }

  ConnectionStep _message(Uint8List message) {
    try {
      final envelope = decodeMessage(message);
      final passedOn =
          envelope.kind == Kind.deviceAdd ||
          envelope.kind == Kind.deviceRemove ||
          envelope.kind == Kind.manifest;
      if (!passedOn && !_same(envelope.sender, _key!)) {
        return _close('a message whose sender is not the connection key');
      }
    } on AxtException {
      // A message that is not valid is the protocol's to answer.
    }
    return MessageTaken(message);
  }

  Closed _close(String reason) {
    _closed = true;
    return Closed(reason);
  }

  static bool _same(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}

final class _DigestSink implements Sink<crypto.Digest> {
  crypto.Digest? value;

  @override
  void add(crypto.Digest data) => value = data;

  @override
  void close() {}
}
