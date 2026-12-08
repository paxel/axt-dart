/// The payload of a QR code and its text (AXT `spec/transports.md`,
/// sections 3.1 to 3.3). The app draws the code and runs the camera.
library;

import 'dart:typed_data';

import 'package:avro/avro.dart';

import 'ed25519.dart' as ed25519;
import 'envelope.dart' show axtSchema;
import 'errors.dart';
import 'limits.dart';
import 'manifest.dart' show isHttpsUrl;
import 'sealing.dart' show isSmallOrderEncryptionKey;

/// Where the app that shows a code listens on the local network.
final class QrLocal {
  QrLocal(List<Uint8List> addresses, this.port)
    : addresses = List.unmodifiable(addresses);

  /// One to four IP addresses, 4 bytes for IPv4 or 16 for IPv6, in network
  /// byte order, in the order to try.
  final List<Uint8List> addresses;

  /// The TCP port.
  final int port;
}

/// The relay and the mailbox for messages to the app that shows a code.
final class QrRelay {
  const QrRelay(this.url, this.mailbox);

  /// The relay's base URL.
  final String url;

  /// The mailbox id, 32 bytes.
  final Uint8List mailbox;
}

/// What a QR code of AXT carries.
final class QrPayload {
  const QrPayload({
    required this.signingKey,
    this.encryptionKey,
    this.local,
    this.relay,
    this.join = false,
  });

  /// The text of a scanned code, checked by every rule of the
  /// specification.
  ///
  /// Throws [AxtException] `QR_VERSION_UNSUPPORTED` for a code of a later
  /// version of AXT, which the app tells its user about, and `QR_INVALID`
  /// for every other text that is not a valid code.
  static Future<QrPayload> parse(String text) async {
    final bytes = _payloadBytes(text);
    if (bytes.isEmpty) throw _invalid('no payload');
    if (bytes[0] != 1) {
      throw const AxtException(
        ErrorCode.qrVersionUnsupported,
        'a payload version this library does not know',
      );
    }
    // The text's limit holds the payload to its own limit: 692 characters
    // after `AXT:` carry at most 432 bytes.
    assert(bytes.length <= limit('transports.qr_payload'));
    final Map<String, Object?> value;
    try {
      value =
          AvroCodec(writer: axtSchema('axt.QrPayload'))
                  .decode(Uint8List.sublistView(bytes, 1))!
              as Map<String, Object?>;
    } on AvroException catch (e) {
      throw _invalid('not an axt.QrPayload: ${e.message}');
    }
    final localValue = value['local'] as Map<String, Object?>?;
    final relayValue = value['relay'] as Map<String, Object?>?;
    final payload = QrPayload(
      signingKey: value['signing_key']! as Uint8List,
      encryptionKey: value['encryption_key'] as Uint8List?,
      local: localValue == null
          ? null
          : QrLocal(
              (localValue['addresses']! as List<Object?>).cast<Uint8List>(),
              localValue['port']! as int,
            ),
      relay: relayValue == null
          ? null
          : QrRelay(
              relayValue['url']! as String,
              relayValue['mailbox']! as Uint8List,
            ),
      join: value['join']! as bool,
    );
    await payload._check();
    return payload;
  }

  /// The Ed25519 public key of the app that shows the code.
  final Uint8List signingKey;

  /// Its X25519 key for messages through the relay, present exactly when
  /// [relay] is.
  final Uint8List? encryptionKey;

  /// Where it listens on the local network while it shows the code.
  final QrLocal? local;

  /// The relay and the mailbox for messages to it.
  final QrRelay? relay;

  /// Whether the code is a join code, for a new device of the same owner.
  final bool join;

  /// Whether the code is a same-phone text: any address of [local] is a
  /// loopback address, in `127.0.0.0/8`, `::1`, or `127.0.0.0/8` mapped
  /// into IPv6 (`spec/transports.md`, section 3.4). The content decides,
  /// not the way the text arrived.
  bool get samePhone => local?.addresses.any(isLoopbackAddress) ?? false;

  /// The payload: the payload version `01` and the `axt.QrPayload`.
  ///
  /// Throws [AxtException] `QR_INVALID` for a payload that breaks a rule.
  Future<Uint8List> encode() async {
    await _check();
    return Uint8List.fromList([
      1,
      ...AvroCodec(writer: axtSchema('axt.QrPayload')).encode({
        'signing_key': signingKey,
        'encryption_key': encryptionKey,
        'local': local == null
            ? null
            : {'addresses': local!.addresses, 'port': local!.port},
        'relay': relay == null
            ? null
            : {'url': relay!.url, 'mailbox': relay!.mailbox},
        'join': join,
      }),
    ]);
  }

  /// The text of the code: `AXT:` and the payload in base32, upper case and
  /// without padding. The app encodes it in alphanumeric mode; error
  /// correction level M suits it.
  ///
  /// Throws [AxtException] `QR_INVALID` for a payload that breaks a rule.
  Future<String> text() async => qrTextOf(await encode());

  Future<void> _check() async {
    if (signingKey.length != 32 || !ed25519.isPointOfOrderL(signingKey)) {
      throw _invalid('signing_key: key not of order L');
    }
    final key = encryptionKey;
    if ((key == null) != (relay == null)) {
      throw _invalid(
        'relay and encryption_key are not both present or both null',
      );
    }
    if (key != null &&
        (key.length != 32 || await isSmallOrderEncryptionKey(key))) {
      throw _invalid('encryption_key is an X25519 key of small order');
    }
    final localValue = local;
    if (localValue != null) {
      if (localValue.addresses.isEmpty ||
          localValue.addresses.length > limit('transports.qr_addresses') ||
          localValue.addresses.any((a) => a.length != 4 && a.length != 16)) {
        throw _invalid(
          'local.addresses is not 1 to 4 addresses of 4 or 16 bytes',
        );
      }
      if (localValue.port < 1 || localValue.port > 65535) {
        throw _invalid('local.port is not 1 to 65535');
      }
    }
    final relayValue = relay;
    if (relayValue != null) {
      if (!isHttpsUrl(
        relayValue.url,
        limit('transports.relay_url'),
        base: true,
      )) {
        throw _invalid(
          'relay.url is not an absolute https base URL of up to 256 bytes',
        );
      }
      if (relayValue.mailbox.length != 32) {
        throw _invalid('relay.mailbox is not 32 bytes');
      }
    }
    if (join && local == null) throw _invalid('a join code without local');
  }
}

AxtException _invalid(String message) =>
    AxtException(ErrorCode.qrInvalid, message);

/// Whether the raw [address], 4 or 16 bytes, is a loopback address: in
/// `127.0.0.0/8`, `::1`, or `127.0.0.0/8` mapped into IPv6
/// (`spec/transports.md`, section 3.4).
bool isLoopbackAddress(List<int> address) {
  if (address.length == 4) return address[0] == 127;
  if (address.length != 16) return false;
  for (var i = 0; i < 10; i++) {
    if (address[i] != 0) return false;
  }
  if (address[10] == 0 && address[11] == 0) {
    // ::1, and no other address of the first 12 zero bytes.
    for (var i = 12; i < 15; i++) {
      if (address[i] != 0) return false;
    }
    return address[15] == 1;
  }
  return address[10] == 0xff && address[11] == 0xff && address[12] == 127;
}

const String _alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/// The text of a code for [payload], the bytes of [QrPayload.encode].
String qrTextOf(Uint8List payload) {
  final out = StringBuffer('AXT:');
  var buffer = 0, bits = 0;
  for (final byte in payload) {
    buffer = (buffer << 8 | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.write(_alphabet[(buffer >> bits) & 31]);
    }
  }
  if (bits > 0) out.write(_alphabet[(buffer << (5 - bits)) & 31]);
  return out.toString();
}

/// The payload bytes of a scanned [text], with the rules of section 3.2.
Uint8List _payloadBytes(String text) {
  if (text.length > limit('transports.qr_text')) {
    throw _invalid('longer than any valid text');
  }
  if (text.length < 4 || text.substring(0, 4).toUpperCase() != 'AXT:') {
    throw _invalid('not the scheme AXT:');
  }
  final body = text.substring(4).toUpperCase();
  // Lengths that base32 without padding cannot produce.
  if (const {1, 3, 6}.contains(body.length % 8)) {
    throw _invalid('not base32 without padding');
  }
  final out = <int>[];
  var buffer = 0, bits = 0;
  for (final unit in body.codeUnits) {
    final digit = _alphabet.codeUnits.indexOf(unit);
    if (digit < 0) throw _invalid('not base32 without padding');
    buffer = (buffer << 5 | digit) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.add((buffer >> bits) & 0xff);
    }
  }
  if (buffer & ((1 << bits) - 1) != 0) {
    throw _invalid('the last character carries bits that are not zero');
  }
  return Uint8List.fromList(out);
}
