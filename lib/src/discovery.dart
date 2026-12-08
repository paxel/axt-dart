/// Discovery of apps on the local network with DNS-Based Service Discovery
/// over Multicast DNS (AXT `spec/transports.md`, section 4.2): the
/// interface the library uses, and its default on `dart:io`.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'qr.dart' show isLoopbackAddress;

/// The service type of AXT.
const String axtServiceType = '_axt._tcp';

/// An app found on the local network. It is identified by the key of its
/// `HELLO` alone, never by its [instance] name.
final class FoundApp {
  FoundApp(this.instance, List<InternetAddress> addresses, this.port)
    : addresses = List.unmodifiable(addresses);

  /// The instance name it advertises.
  final String instance;

  /// Its addresses, to try in their order.
  final List<InternetAddress> addresses;

  /// Its TCP port.
  final int port;
}

/// An advertisement that runs until it is stopped.
abstract interface class Advertising {
  /// Stops advertising; others learn that the instance is gone.
  Future<void> stop();
}

/// How the library advertises the app and finds others. The default is
/// [MdnsDiscovery]; an app can plug in the discovery of its platform, such
/// as NSD on Android or Bonjour on iOS.
abstract interface class AxtDiscovery {
  /// Advertises the service `_axt._tcp` under [instance] on [port], with
  /// the TXT entry `txtvers=1`.
  ///
  /// [instance] is seen by everyone on the network: it must not carry the
  /// signing key or anything derived from it.
  Future<Advertising> advertise({required String instance, required int port});

  /// The apps found while the stream is listened to.
  Stream<FoundApp> browse();
}

const int _typeA = 1;
const int _typePtr = 12;
const int _typeTxt = 16;
const int _typeAaaa = 28;
const int _typeSrv = 33;
const int _typeAny = 255;
const int _classIn = 1;
const int _cacheFlush = 0x8000;
const int _ttlHost = 120;
const int _ttlOther = 4500;

/// One resource record of a DNS message.
final class DnsRecord {
  const DnsRecord(
    this.name,
    this.type,
    this.ttl,
    this.data, {
    this.flush = false,
    this.labels,
  });

  /// The owner name, its labels joined with dots.
  final String name;

  /// The owner name as DNS labels, where a label holds a dot.
  final Uint8List? labels;
  final int type;
  final int ttl;
  final bool flush;

  /// The RDATA, with names written out uncompressed.
  final Uint8List data;
}

/// A DNS message, as far as mDNS needs it.
final class DnsMessage {
  const DnsMessage({
    required this.response,
    this.questions = const [],
    this.answers = const [],
    this.additional = const [],
  });

  final bool response;
  final List<({String name, int type})> questions;
  final List<DnsRecord> answers;
  final List<DnsRecord> additional;

  /// The message's bytes, without name compression.
  Uint8List encode() {
    final out = BytesBuilder();
    void u16(int n) => out.add([n >> 8 & 0xff, n & 0xff]);
    void u32(int n) =>
        out.add([n >> 24 & 0xff, n >> 16 & 0xff, n >> 8 & 0xff, n & 0xff]);
    u16(0);
    u16(response ? 0x8400 : 0);
    u16(questions.length);
    u16(answers.length);
    u16(0);
    u16(additional.length);
    for (final q in questions) {
      out.add(dnsName(q.name));
      u16(q.type);
      u16(_classIn);
    }
    for (final r in [...answers, ...additional]) {
      out.add(r.labels ?? dnsName(r.name));
      u16(r.type);
      u16(_classIn | (r.flush ? _cacheFlush : 0));
      u32(r.ttl);
      u16(r.data.length);
      out.add(r.data);
    }
    return out.takeBytes();
  }

  /// Reads [bytes]; null for bytes that are not a DNS message.
  static DnsMessage? decode(Uint8List bytes) {
    try {
      final reader = _Reader(bytes);
      reader.u16();
      final flags = reader.u16();
      final counts = [reader.u16(), reader.u16(), reader.u16(), reader.u16()];
      final questions = <({String name, int type})>[];
      for (var i = 0; i < counts[0]; i++) {
        final name = reader.name();
        final type = reader.u16();
        reader.u16();
        questions.add((name: name, type: type));
      }
      final records = <DnsRecord>[];
      for (var i = 0; i < counts[1] + counts[2] + counts[3]; i++) {
        final name = reader.name();
        final type = reader.u16();
        final klass = reader.u16();
        final ttl = reader.u32();
        final length = reader.u16();
        final end = reader.offset + length;
        if (end > bytes.length) return null;
        Uint8List data;
        if (type == _typePtr) {
          data = _encodeLabels(reader.labels());
        } else if (type == _typeSrv) {
          final head = bytes.sublist(reader.offset, reader.offset + 6);
          reader.offset += 6;
          data = Uint8List.fromList([
            ...head,
            ..._encodeLabels(reader.labels()),
          ]);
        } else {
          data = Uint8List.fromList(bytes.sublist(reader.offset, end));
        }
        reader.offset = end;
        records.add(
          DnsRecord(name, type, ttl, data, flush: klass & _cacheFlush != 0),
        );
      }
      // The records of all three sections, as answers.
      return DnsMessage(
        response: flags & 0x8000 != 0,
        questions: questions,
        answers: records,
      );
    } on RangeError {
      return null;
    } on FormatException {
      return null;
    }
  }
}

final class _Reader {
  _Reader(this.bytes);

  final Uint8List bytes;
  int offset = 0;

  int u16() {
    final n = bytes[offset] << 8 | bytes[offset + 1];
    offset += 2;
    return n;
  }

  int u32() => u16() << 16 | u16();

  String name() => labels().join('.');

  /// The labels of a name, following compression pointers.
  List<String> labels() {
    final labels = <String>[];
    var at = offset;
    var jumped = false;
    var jumps = 0;
    while (true) {
      final length = bytes[at];
      if (length & 0xc0 == 0xc0) {
        if (++jumps > 32) throw const FormatException('a loop of pointers');
        final target = (length & 0x3f) << 8 | bytes[at + 1];
        if (!jumped) offset = at + 2;
        jumped = true;
        at = target;
        continue;
      }
      if (length == 0) {
        if (!jumped) offset = at + 1;
        return labels;
      }
      labels.add(
        utf8.decode(
          bytes.sublist(at + 1, at + 1 + length),
          allowMalformed: true,
        ),
      );
      at += 1 + length;
    }
  }
}

/// [name] as DNS labels, split at its dots, after [firstLabel], which may
/// hold dots of its own (an instance name).
Uint8List dnsName(String name, {String? firstLabel}) =>
    _encodeLabels([?firstLabel, ...name.split('.').where((l) => l.isNotEmpty)]);

Uint8List _encodeLabels(List<String> labels) {
  final out = BytesBuilder();
  for (final label in labels) {
    final bytes = utf8.encode(label);
    if (bytes.length > 63) {
      throw ArgumentError.value(label, 'name', 'a label above 63 bytes');
    }
    out
      ..addByte(bytes.length)
      ..add(bytes);
  }
  out.addByte(0);
  return out.takeBytes();
}

/// What one advertisement answers: its names and records.
final class MdnsAdvert {
  MdnsAdvert({
    required this.instance,
    required this.port,
    required this.host,
    required List<InternetAddress> addresses,
  }) : addresses = List.unmodifiable(addresses) {
    if (instance.isEmpty || utf8.encode(instance).length > 63) {
      throw ArgumentError.value(instance, 'instance', 'not 1 to 63 bytes');
    }
  }

  final String instance;
  final int port;

  /// The host name, without `.local`.
  final String host;
  final List<InternetAddress> addresses;

  static const String _service = '$axtServiceType.local';
  String get _hostName => '$host.local';

  /// The instance name as DNS labels: the instance is one label.
  Uint8List get _instanceLabels => dnsName(_service, firstLabel: instance);

  DnsRecord _ptr(int ttl) =>
      DnsRecord(_service, _typePtr, ttl, _instanceLabels);

  List<DnsRecord> _instanceRecords(int ttl) => [
    DnsRecord(
      '$instance.$_service',
      _typeSrv,
      ttl,
      Uint8List.fromList([
        0,
        0,
        0,
        0,
        port >> 8 & 0xff,
        port & 0xff,
        ...dnsName(_hostName),
      ]),
      flush: true,
      labels: _instanceLabels,
    ),
    DnsRecord(
      '$instance.$_service',
      _typeTxt,
      ttl,
      Uint8List.fromList([9, ...ascii.encode('txtvers=1')]),
      flush: true,
      labels: _instanceLabels,
    ),
  ];

  List<DnsRecord> _hostRecords(int ttl) => [
    for (final address in addresses)
      DnsRecord(
        _hostName,
        address.type == InternetAddressType.IPv4 ? _typeA : _typeAaaa,
        ttl,
        address.rawAddress,
        flush: true,
      ),
  ];

  /// The announcement, or with [goodbye] the message that withdraws it.
  Uint8List announcement({bool goodbye = false}) => DnsMessage(
    response: true,
    answers: [
      _ptr(goodbye ? 0 : _ttlOther),
      ..._instanceRecords(goodbye ? 0 : _ttlOther),
      ..._hostRecords(goodbye ? 0 : _ttlHost),
    ],
  ).encode();

  /// The answer to the query [message], or null when it asks nothing of
  /// this advertisement.
  Uint8List? answer(DnsMessage message) {
    if (message.response) return null;
    final answers = <DnsRecord>[];
    final additional = <DnsRecord>[];
    final instanceName = '$instance.$_service';
    for (final q in message.questions) {
      final name = q.name.toLowerCase();
      final any = q.type == _typeAny;
      if (name == _service.toLowerCase() && (q.type == _typePtr || any)) {
        answers.add(_ptr(_ttlOther));
        additional
          ..addAll(_instanceRecords(_ttlOther))
          ..addAll(_hostRecords(_ttlHost));
      } else if (name == instanceName.toLowerCase() &&
          (q.type == _typeSrv || q.type == _typeTxt || any)) {
        answers.addAll(_instanceRecords(_ttlOther));
        additional.addAll(_hostRecords(_ttlHost));
      } else if (name == _hostName.toLowerCase() &&
          (q.type == _typeA || q.type == _typeAaaa || any)) {
        answers.addAll(_hostRecords(_ttlHost));
      }
    }
    if (answers.isEmpty) return null;
    return DnsMessage(
      response: true,
      answers: answers,
      additional: additional,
    ).encode();
  }
}

/// The query for the instances of `_axt._tcp`.
Uint8List browseQuery() => const DnsMessage(
  response: false,
  questions: [(name: '$axtServiceType.local', type: _typePtr)],
).encode();

/// What a browser has learned from the responses it got.
final class MdnsCollector {
  final Map<String, String> _instances = {};
  final Map<String, ({String host, int port})> _services = {};
  final Map<String, List<InternetAddress>> _hosts = {};
  final Map<String, String> _reported = {};

  /// The most apps and addresses of one host it keeps; the network decides
  /// what arrives, so what is kept has a bound.
  static const int maxApps = 256;
  static const int maxAddresses = 8;

  /// Takes the response [message]; gives the apps it completes or changes.
  /// Only records of AXT apps and of the hosts they name are kept.
  List<FoundApp> take(DnsMessage message) {
    if (!message.response) return const [];
    const service = '$axtServiceType.local';
    for (final r in message.answers) {
      final name = r.name.toLowerCase();
      switch (r.type) {
        case _typePtr when name == service:
          final labels = _labels(r.data);
          if (labels == null || labels.length < 2) continue;
          final full = labels.join('.').toLowerCase();
          if (r.ttl == 0) {
            _instances.remove(full);
            _services.remove(full);
            _reported.remove(full);
          } else if (_instances.length < maxApps ||
              _instances.containsKey(full)) {
            _instances[full] = labels.first;
          }
        case _typeSrv when r.data.length > 7 && name.endsWith('.$service'):
          final target = _labels(Uint8List.sublistView(r.data, 6));
          if (target == null) continue;
          if (_services.length >= maxApps && !_services.containsKey(name)) {
            continue;
          }
          _services[name] = (
            host: target.join('.').toLowerCase(),
            port: r.data[4] << 8 | r.data[5],
          );
      }
    }
    final targets = {for (final s in _services.values) s.host};
    _hosts.removeWhere((host, _) => !targets.contains(host));
    for (final r in message.answers) {
      final name = r.name.toLowerCase();
      if (!targets.contains(name)) continue;
      if ((r.type == _typeA && r.data.length == 4) ||
          (r.type == _typeAaaa && r.data.length == 16)) {
        // Discovery is not used on the same phone (transports.md, section
        // 3.4): a loopback address of an announcement is dropped.
        if (isLoopbackAddress(r.data)) continue;
        final address = InternetAddress.fromRawAddress(r.data);
        final known = _hosts.putIfAbsent(name, () => []);
        if (known.contains(address)) continue;
        if (known.length >= maxAddresses) known.removeAt(0);
        known.add(address);
      }
    }
    final found = <FoundApp>[];
    for (final MapEntry(key: full, value: instance) in _instances.entries) {
      final service = _services[full];
      if (service == null) continue;
      final addresses = _hosts[service.host];
      if (addresses == null || addresses.isEmpty) continue;
      final app = FoundApp(instance, addresses, service.port);
      final seen =
          '${service.port} ${addresses.map((a) => a.address).join(' ')}';
      if (_reported[full] == seen) continue;
      _reported[full] = seen;
      found.add(app);
    }
    return found;
  }

  static List<String>? _labels(Uint8List bytes) {
    final labels = <String>[];
    var at = 0;
    while (at < bytes.length) {
      final length = bytes[at];
      if (length == 0) return labels;
      if (length > 63 || at + 1 + length > bytes.length) return null;
      labels.add(
        utf8.decode(
          bytes.sublist(at + 1, at + 1 + length),
          allowMalformed: true,
        ),
      );
      at += 1 + length;
    }
    return null;
  }
}

/// The default discovery: a Multicast DNS responder and browser of its own
/// on `dart:io`, over IPv4. On Android the app holds a multicast lock while
/// it runs; on iOS it needs the multicast entitlement.
///
/// Loopback addresses stay out of it both ways, since discovery is not used
/// on the same phone (`spec/transports.md`, section 3.4): without a network
/// address an advertisement announces nothing, and a loopback address of
/// another announcement is dropped; an app left without addresses is not
/// reported.
final class MdnsDiscovery implements AxtDiscovery {
  MdnsDiscovery({this.port = 5353, this.ownAddresses = _ownAddresses});

  /// The mDNS port; another only for tests.
  final int port;

  /// The device's addresses to announce; others only for tests.
  final Future<List<InternetAddress>> Function() ownAddresses;

  static final InternetAddress _group = InternetAddress('224.0.0.251');

  Future<RawDatagramSocket> _socket() async {
    final socket = await RawDatagramSocket.bind(
      InternetAddress.anyIPv4,
      port,
      reuseAddress: true,
      reusePort: !Platform.isWindows && !Platform.isAndroid,
    );
    socket
      ..multicastLoopback = true
      ..multicastHops = 255
      ..joinMulticast(_group);
    return socket;
  }

  /// The IPv4 addresses of the device on its networks; none without a
  /// network, since discovery is not used on the same phone
  /// (`spec/transports.md`, section 3.4).
  static Future<List<InternetAddress>> _ownAddresses() async {
    final interfaces = await NetworkInterface.list(
      type: InternetAddressType.IPv4,
    );
    return [
      for (final i in interfaces) ...i.addresses.where((a) => !a.isLoopback),
    ];
  }

  @override
  Future<Advertising> advertise({
    required String instance,
    required int port,
  }) async {
    // A host name of its own for each advertisement, so that it says
    // nothing about the device either.
    final addresses = [
      for (final a in await ownAddresses())
        if (!isLoopbackAddress(a.rawAddress)) a,
    ];
    // Without a network address nothing is announced, until the app
    // advertises again.
    if (addresses.isEmpty) return _MdnsAdvertising(() async {});
    final random = Random.secure();
    final host =
        'axt-${List.generate(6, (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
    final advert = MdnsAdvert(
      instance: instance,
      port: port,
      host: host,
      addresses: addresses,
    );
    final socket = await _socket();
    void send(Uint8List bytes) => socket.send(bytes, _group, this.port);
    socket.listen((event) {
      if (event != RawSocketEvent.read) return;
      final datagram = socket.receive();
      if (datagram == null) return;
      final message = DnsMessage.decode(datagram.data);
      if (message == null) return;
      final answer = advert.answer(message);
      if (answer != null) send(answer);
    });
    send(advert.announcement());
    final again = Timer(
      const Duration(seconds: 1),
      () => send(advert.announcement()),
    );
    return _MdnsAdvertising(() async {
      again.cancel();
      send(advert.announcement(goodbye: true));
      await Future<void>.delayed(const Duration(milliseconds: 50));
      socket.close();
    });
  }

  @override
  Stream<FoundApp> browse() {
    late StreamController<FoundApp> controller;
    RawDatagramSocket? socket;
    Timer? timer;
    controller = StreamController<FoundApp>(
      onListen: () async {
        try {
          socket = await _socket();
        } on SocketException catch (e) {
          controller
            ..addError(e)
            ..close();
          return;
        }
        final collector = MdnsCollector();
        socket!.listen((event) {
          if (event != RawSocketEvent.read) return;
          final datagram = socket!.receive();
          if (datagram == null) return;
          final message = DnsMessage.decode(datagram.data);
          if (message == null) return;
          for (final app in collector.take(message)) {
            if (!controller.isClosed) controller.add(app);
          }
        });
        // Queries at 0, 1, 3, 7, … seconds, then once a minute.
        var wait = const Duration(seconds: 1);
        void query() {
          socket?.send(browseQuery(), _group, port);
          timer = Timer(wait, query);
          wait = wait * 2 > const Duration(minutes: 1)
              ? const Duration(minutes: 1)
              : wait * 2;
        }

        query();
      },
      onCancel: () {
        timer?.cancel();
        socket?.close();
      },
    );
    return controller.stream;
  }
}

final class _MdnsAdvertising implements Advertising {
  _MdnsAdvertising(this._stop);

  final Future<void> Function() _stop;
  bool _stopped = false;

  @override
  Future<void> stop() async {
    if (_stopped) return;
    _stopped = true;
    await _stop();
  }
}
