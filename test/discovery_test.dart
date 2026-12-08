import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:axt_protocol/src/discovery.dart';
import 'package:test/test.dart';

void main() {
  final address = InternetAddress('192.168.1.20');

  MdnsAdvert advert(String instance) => MdnsAdvert(
    instance: instance,
    port: 40123,
    host: 'axt-0a1b2c',
    addresses: [address],
  );

  DnsMessage roundTrip(Uint8List bytes) => DnsMessage.decode(bytes)!;

  test('a browse query is answered with PTR, SRV, TXT and A', () {
    final answer = advert('Kitchen tablet').answer(roundTrip(browseQuery()))!;
    final message = roundTrip(answer);
    expect(message.response, isTrue);
    expect({for (final r in message.answers) r.type}, {12, 33, 16, 1});
    final txt = message.answers.firstWhere((r) => r.type == 16);
    expect(String.fromCharCodes(txt.data.sublist(1)), 'txtvers=1');

    final found = MdnsCollector().take(message);
    expect(found.single.instance, 'Kitchen tablet');
    expect(found.single.port, 40123);
    expect(found.single.addresses, [address]);
  });

  test('an instance name with dots stays one label', () {
    final found = MdnsCollector().take(
      roundTrip(advert('v1.2 of Bob').announcement()),
    );
    expect(found.single.instance, 'v1.2 of Bob');
  });

  test('an app is reported again only when it changed', () {
    final collector = MdnsCollector();
    final announcement = roundTrip(advert('A').announcement());
    expect(collector.take(announcement), hasLength(1));
    expect(collector.take(announcement), isEmpty);
    collector.take(roundTrip(advert('A').announcement(goodbye: true)));
    expect(collector.take(announcement), hasLength(1));
  });

  test('queries for other services and responses go unanswered', () {
    final other = const DnsMessage(
      response: false,
      questions: [(name: '_http._tcp.local', type: 12)],
    ).encode();
    expect(advert('A').answer(roundTrip(other)), isNull);
    expect(advert('A').answer(roundTrip(advert('B').announcement())), isNull);
  });

  test('names compressed with pointers are read', () {
    // A response whose PTR data points back at the question's name.
    final bytes = Uint8List.fromList([
      0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, //
      4, ...'_axt'.codeUnits, 4, ...'_tcp'.codeUnits, 5, ...'local'.codeUnits,
      0, 0, 12, 0, 1, //
      0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, 4, //
      1, 0x41, 0xc0, 12,
    ]);
    final message = DnsMessage.decode(bytes)!;
    expect(message.answers.single.name, '_axt._tcp.local');
    expect(message.questions.single.name, '_axt._tcp.local');
  });

  test('bytes that are not a DNS message are dropped', () {
    expect(DnsMessage.decode(Uint8List.fromList([1, 2, 3])), isNull);
    // A loop of pointers.
    expect(
      DnsMessage.decode(
        Uint8List.fromList([0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12]),
      ),
      isNull,
    );
  });

  test('what the collector keeps has a bound', () {
    Uint8List name(List<String> labels) => Uint8List.fromList([
      for (final l in labels) ...[l.length, ...l.codeUnits],
      0,
    ]);
    DnsRecord ptr(String instance) => DnsRecord(
      '_axt._tcp.local',
      12,
      120,
      name([instance, '_axt', '_tcp', 'local']),
    );
    DnsRecord srv(String instance, String host) => DnsRecord(
      '$instance._axt._tcp.local',
      33,
      120,
      Uint8List.fromList([
        0,
        0,
        0,
        0,
        0x9c,
        0x40,
        ...name([host, 'local']),
      ]),
    );
    DnsRecord a(String host, int last) =>
        DnsRecord('$host.local', 1, 120, Uint8List.fromList([10, 0, 0, last]));
    final collector = MdnsCollector();
    // Addresses of a host no AXT app names are not kept.
    collector.take(DnsMessage(response: true, answers: [a('printer', 1)]));
    expect(
      collector.take(
        DnsMessage(response: true, answers: [ptr('p'), srv('p', 'printer')]),
      ),
      isEmpty,
    );
    final many = collector.take(
      DnsMessage(
        response: true,
        answers: [
          ptr('x'),
          srv('x', 'host'),
          for (var i = 0; i < 12; i++) a('host', i),
        ],
      ),
    );
    expect(many.single.addresses, hasLength(MdnsCollector.maxAddresses));
    final flood = collector.take(
      DnsMessage(
        response: true,
        answers: [
          for (var i = 0; i < 300; i++) ...[ptr('i$i'), srv('i$i', 'host')],
          a('host', 99),
        ],
      ),
    );
    expect(flood.length, lessThanOrEqualTo(MdnsCollector.maxApps));
  });

  test('queries for the instance and its host are answered', () {
    DnsMessage ask(String name, int type) => roundTrip(
      DnsMessage(
        response: false,
        questions: [(name: name, type: type)],
      ).encode(),
    );
    final srv = roundTrip(
      advert('Kitchen').answer(ask('kitchen._axt._tcp.local', 33))!,
    );
    expect({for (final r in srv.answers) r.type}, {33, 16, 1});
    final host = roundTrip(
      advert('Kitchen').answer(ask('axt-0a1b2c.local', 1))!,
    );
    expect([for (final r in host.answers) r.type], [1]);
  });

  test('IPv6 addresses of a host are collected', () {
    final v6 = InternetAddress('fe80::1');
    final message = DnsMessage(
      response: true,
      answers: [
        ...roundTrip(advert('A').announcement()).answers,
        DnsRecord('axt-0a1b2c.local', 28, 120, v6.rawAddress),
      ],
    );
    expect(MdnsCollector().take(message).single.addresses, [address, v6]);
  });

  test('loopback addresses of an announcement are dropped', () {
    DnsMessage announced(List<InternetAddress> addresses) => DnsMessage(
      response: true,
      answers: [
        ...roundTrip(advert('A').announcement()).answers
            .where((r) => r.type != 1),
        for (final a in addresses)
          DnsRecord(
            'axt-0a1b2c.local',
            a.type == InternetAddressType.IPv4 ? 1 : 28,
            120,
            a.rawAddress,
          ),
      ],
    );
    final loopbacks = [
      InternetAddress.loopbackIPv4,
      InternetAddress('127.1.2.3'),
      InternetAddress.loopbackIPv6,
      InternetAddress('::ffff:127.0.0.1'),
    ];
    expect(MdnsCollector().take(announced(loopbacks)), isEmpty);
    expect(
      MdnsCollector().take(announced([...loopbacks, address])).single.addresses,
      [address],
    );
  });

  test('a name with a label above 63 bytes is refused', () {
    expect(() => dnsName('${'x' * 64}.local'), throwsArgumentError);
  });

  test('an instance name above 63 bytes is refused', () {
    expect(() => advert('x' * 64), throwsArgumentError);
  });

  test('a browser finds an advertised app over multicast', () async {
    final discovery = MdnsDiscovery(port: 53535);
    final Advertising advertising;
    try {
      advertising = await discovery.advertise(
        instance: 'axt test',
        port: 40999,
      );
    } on SocketException catch (e) {
      markTestSkipped('no multicast here: $e');
      return;
    }
    try {
      final found = await discovery
          .browse()
          .firstWhere((app) => app.instance == 'axt test')
          .timeout(const Duration(seconds: 5));
      expect(found.port, 40999);
    } on TimeoutException {
      markTestSkipped('multicast is not delivered here');
    } finally {
      await advertising.stop();
    }
  }, timeout: const Timeout(Duration(seconds: 20)));

  test('an advertisement is announced again after a second', () async {
    final sent = <DnsMessage>[];
    final RawDatagramSocket browser;
    try {
      browser = await RawDatagramSocket.bind(
        InternetAddress.anyIPv4,
        53536,
        reuseAddress: true,
        reusePort: true,
      );
      browser.joinMulticast(InternetAddress('224.0.0.251'));
    } on SocketException catch (e) {
      markTestSkipped('no multicast here: $e');
      return;
    }
    browser.listen((event) {
      final datagram = browser.receive();
      if (datagram == null) return;
      final message = DnsMessage.decode(datagram.data);
      if (message != null && message.response) sent.add(message);
    });
    final advertising = await MdnsDiscovery(port: 53536)
        .advertise(instance: 'axt again', port: 40998);
    await Future<void>.delayed(const Duration(milliseconds: 1500));
    browser.close();
    await advertising.stop();
    if (sent.isEmpty) {
      markTestSkipped('multicast is not delivered here');
      return;
    }
    // The announcement at once and the one a second later.
    expect(sent, hasLength(2));
  });

  test('without a network address nothing is announced', () async {
    final sent = <DnsMessage>[];
    final RawDatagramSocket browser;
    try {
      browser = await RawDatagramSocket.bind(
        InternetAddress.anyIPv4,
        53537,
        reuseAddress: true,
        reusePort: true,
      );
      browser.joinMulticast(InternetAddress('224.0.0.251'));
    } on SocketException catch (e) {
      markTestSkipped('no multicast here: $e');
      return;
    }
    browser.listen((event) {
      final datagram = browser.receive();
      if (datagram == null) return;
      final message = DnsMessage.decode(datagram.data);
      if (message != null && message.response) sent.add(message);
    });
    for (final own in [
      <InternetAddress>[],
      [InternetAddress.loopbackIPv4],
    ]) {
      final advertising = await MdnsDiscovery(
        port: 53537,
        ownAddresses: () async => own,
      ).advertise(instance: 'axt offline', port: 40997);
      await Future<void>.delayed(const Duration(milliseconds: 1200));
      await advertising.stop();
    }
    browser.close();
    expect(sent, isEmpty);
  });

  test('a browser that cannot bind its port reports the error', () async {
    // A socket that does not share its port keeps others from it.
    final holder = await RawDatagramSocket.bind(
      InternetAddress.anyIPv4,
      0,
      reuseAddress: false,
    );
    await expectLater(
      MdnsDiscovery(port: holder.port).browse(),
      emitsError(isA<SocketException>()),
    );
    holder.close();
  });
}
