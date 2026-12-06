/// The server's certificate of a connection on the local network: a
/// self-signed X.509 certificate of an ECDSA key on the curve P-256, made
/// anew each time the app listens and never stored (AXT
/// `spec/transports.md`, section 4.3).
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:pointycastle/export.dart';

/// A certificate with its private key, in the forms `dart:io` takes.
final class ServerCertificate {
  ServerCertificate._(this.der, this._privateKeyDer);

  /// A new key on P-256 and its self-signed certificate.
  factory ServerCertificate.generate({DateTime? now}) {
    final random = FortunaRandom()
      ..seed(
        KeyParameter(
          Uint8List.fromList([
            for (var i = 0; i < 32; i++) Random.secure().nextInt(256),
          ]),
        ),
      );
    final domain = ECDomainParameters('prime256v1');
    final generator = ECKeyGenerator()
      ..init(
        ParametersWithRandom(ECKeyGeneratorParameters(domain), random),
      );
    final pair = generator.generateKeyPair();
    final privateKey = pair.privateKey;
    final publicKey = pair.publicKey.Q!.getEncoded(false);
    final time = (now ?? DateTime.now()).toUtc();
    final name = _sequence([
      _set([
        _sequence([_oid(_commonName), _utf8String('axt')]),
      ]),
    ]);
    final tbs = _sequence([
      _tagged(0xa0, _integer(BigInt.two)),
      _integer(_serial(random)),
      _sequence([_oid(_ecdsaWithSha256)]),
      name,
      _sequence([
        _utcTime(time.subtract(const Duration(days: 1))),
        _utcTime(time.add(const Duration(days: 30))),
      ]),
      name,
      _sequence([
        _sequence([_oid(_ecPublicKey), _oid(_prime256v1)]),
        _bitString(publicKey),
      ]),
    ]);
    final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
      ..init(true, PrivateKeyParameter<ECPrivateKey>(privateKey));
    final signature = signer.generateSignature(tbs) as ECSignature;
    final certificate = _sequence([
      tbs,
      _sequence([_oid(_ecdsaWithSha256)]),
      _bitString(_sequence([_integer(signature.r), _integer(signature.s)])),
    ]);
    final keyDer = _sequence([
      _integer(BigInt.one),
      _tlv(0x04, _unsigned(privateKey.d!, 32)),
      _tagged(0xa0, _oid(_prime256v1)),
      _tagged(0xa1, _bitString(publicKey)),
    ]);
    return ServerCertificate._(certificate, keyDer);
  }

  /// The certificate's DER bytes, as they travel in the TLS Certificate
  /// message.
  final Uint8List der;

  final Uint8List _privateKeyDer;

  /// The SHA-256 of [der], which both `HELLO` frames sign.
  Uint8List get sha256 => Uint8List.fromList(crypto.sha256.convert(der).bytes);

  /// The certificate in PEM.
  List<int> get certificatePem => _pem('CERTIFICATE', der);

  /// The private key in PEM, SEC 1.
  List<int> get privateKeyPem => _pem('EC PRIVATE KEY', _privateKeyDer);
}

const List<int> _commonName = [2, 5, 4, 3];
const List<int> _ecdsaWithSha256 = [1, 2, 840, 10045, 4, 3, 2];
const List<int> _ecPublicKey = [1, 2, 840, 10045, 2, 1];
const List<int> _prime256v1 = [1, 2, 840, 10045, 3, 1, 7];

List<int> _pem(String label, List<int> der) {
  final base64 = base64Encode(der);
  final lines = [
    for (var i = 0; i < base64.length; i += 64)
      base64.substring(i, min(i + 64, base64.length)),
  ];
  return ascii.encode(
    '-----BEGIN $label-----\n${lines.join('\n')}\n-----END $label-----\n',
  );
}

BigInt _serial(SecureRandom random) {
  final bytes = random.nextBytes(16)..[0] &= 0x7f;
  return _bigInt(bytes) + BigInt.one;
}

BigInt _bigInt(List<int> bytes) =>
    bytes.fold(BigInt.zero, (n, b) => (n << 8) | BigInt.from(b));

Uint8List _unsigned(BigInt n, int length) {
  final out = Uint8List(length);
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (n & BigInt.from(0xff)).toInt();
    n >>= 8;
  }
  return out;
}

Uint8List _tlv(int tag, List<int> content) {
  final length = content.length;
  final head = <int>[tag];
  if (length < 0x80) {
    head.add(length);
  } else {
    final bytes = <int>[];
    for (var n = length; n > 0; n >>= 8) {
      bytes.insert(0, n & 0xff);
    }
    head
      ..add(0x80 | bytes.length)
      ..addAll(bytes);
  }
  return Uint8List.fromList([...head, ...content]);
}

Uint8List _sequence(List<List<int>> items) =>
    _tlv(0x30, [for (final item in items) ...item]);

Uint8List _set(List<List<int>> items) =>
    _tlv(0x31, [for (final item in items) ...item]);

Uint8List _tagged(int tag, List<int> content) => _tlv(tag, content);

Uint8List _integer(BigInt n) {
  var bytes = n == BigInt.zero
      ? [0]
      : _unsigned(n, (n.bitLength + 7) ~/ 8).toList();
  if (bytes.first & 0x80 != 0) bytes = [0, ...bytes];
  return _tlv(0x02, bytes);
}

Uint8List _bitString(List<int> bytes) => _tlv(0x03, [0, ...bytes]);

Uint8List _utf8String(String text) => _tlv(0x0c, utf8.encode(text));

Uint8List _utcTime(DateTime time) {
  String two(int n) => n.toString().padLeft(2, '0');
  return _tlv(
    0x17,
    ascii.encode(
      '${two(time.year % 100)}${two(time.month)}${two(time.day)}'
      '${two(time.hour)}${two(time.minute)}${two(time.second)}Z',
    ),
  );
}

Uint8List _oid(List<int> arcs) {
  final out = <int>[40 * arcs[0] + arcs[1]];
  for (final arc in arcs.skip(2)) {
    final groups = <int>[];
    var n = arc;
    do {
      groups.insert(0, n & 0x7f);
      n >>= 7;
    } while (n > 0);
    for (var i = 0; i < groups.length - 1; i++) {
      groups[i] |= 0x80;
    }
    out.addAll(groups);
  }
  return _tlv(0x06, out);
}
