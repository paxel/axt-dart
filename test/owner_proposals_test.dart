import 'dart:async';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:axt_protocol/axt_protocol.dart';
import 'package:axt_protocol/src/envelope.dart';
import 'package:axt_protocol/src/local_connection.dart';
import 'package:axt_protocol/src/ed25519.dart' show sign;
import 'package:axt_protocol/src/element_parts.dart' show encodeElementPart;
import 'package:axt_protocol/src/signing.dart';
import 'package:test/test.dart';

import 'connection_test.dart' show App, loopback;
import 'key_fixtures.dart';
import 'node_test.dart'
    show
        MemoryStore,
        manifest,
        manifestOfNotes,
        memo,
        note,
        recordTarget,
        relation;

void main() {
  late TestKey a, b, c;
  setUpAll(() async {
    a = await TestKey.named('owner proposals a');
    b = await TestKey.named('owner proposals b');
    c = await TestKey.named('owner proposals c');
  });

  /// The owner's app, which takes proposals for memos.
  Future<App> owner([TestKey? key, DateTime Function()? clock]) async {
    final store = MemoryStore();
    return App(
      await AxtNode.open(
        store: store,
        clock: clock,
        signingSeed: (key ?? a).seed,
        manifest: {
          ...manifest('Notes'),
          'sends': [
            {
              'type': memo.name,
              'min_version': 1,
              'max_version': null,
              'proposals': true,
            },
          ],
        },
        readers: [memo],
      ),
      store,
    );
  }

  /// A message of [key] about [id] at [version].
  Future<Uint8List> signed(
    TestKey key,
    Kind kind,
    String schema,
    Map<String, Object?> body, {
    required String id,
    int version = 1,
  }) async {
    final unsigned = encodeMessage(
      Envelope(
        kind: kind,
        sender: key.public,
        record: RecordRef(id, version),
        body: AvroCodec(writer: axtSchema(schema)).encodeSingleObject(body),
        signature: Uint8List(64),
      ),
    );
    final signature = await sign(key.seed, signedBytesOfLiveMessage(unsigned));
    return unsigned..setAll(unsigned.length - 64, signature);
  }

  Future<Uint8List> manifestOf(TestKey key) async {
    final unsigned = encodeMessage(
      Envelope(
        kind: Kind.manifest,
        sender: key.public,
        record: null,
        body: AvroCodec(writer: axtSchema('axt.Manifest'))
            .encodeSingleObject({...manifest('Other'), 'revision': 1}),
        signature: Uint8List(64),
      ),
    );
    final signature = await sign(key.seed, signedBytesOfLiveMessage(unsigned));
    return unsigned..setAll(unsigned.length - 64, signature);
  }

  /// A `PROPOSAL` of the app of c that the record [id] gets [text].
  Future<Uint8List> proposal(
    String id,
    String proposalId,
    String text, {
    TestKey? device,
  }) {
    final to = device ?? a;
    return signed(c, Kind.proposal, 'axt.Proposal', {
      'to': to.public,
      'proposal_id': proposalId,
      'fields': [
        {
          'name': 'text',
          'schema': crc64ToBytes(memo.schema.crc64),
          'value': AvroCodec(
            writer: memo.schema.fields
                .firstWhere((f) => f.name == 'text')
                .schema,
          ).encode(text),
        },
      ],
    }, id: id);
  }

  /// The app's shares, answers and shown proposals, as its handlers see
  /// them.
  final shared = <(String, String)>{};
  final answers =
      <(String, String), ({bool accepted, String id, int version})>{};
  final shown = <Proposal>[];
  final ProposalHandlers handlers = (
    mayPropose: (sender, id) async => shared.contains((sender, id)),
    answerOf: (sender, proposalId) async => answers[(sender, proposalId)],
    onProposal: (proposal) async => shown.add(proposal),
  );
  setUp(() {
    shared.clear();
    answers.clear();
    shown.clear();
  });

  /// The app of c connects to [app] as a raw peer; gives the raw side's
  /// messages and the connection's end.
  Future<
    ({
      LocalConnection raw,
      StreamIterator<LocalEvent> events,
      Future<void> Function() close,
    })
  >
  connectTo(App app, {ProposalHandlers? proposals}) async {
    final listen = await app.node.listen(
      handlers: app.handlers,
      proposals: proposals,
      address: loopback,
    );
    final incoming = listen.connections.first;
    final raw = await LocalConnection.connect(
      addresses: [loopback],
      port: listen.port,
      seed: c.seed,
    );
    final events = StreamIterator(raw.events);
    await events.moveNext();
    final connection = await incoming;
    raw.send(await manifestOf(c));
    final connectionEvents = StreamIterator(connection.events);
    while (await connectionEvents.moveNext()) {
      final event = connectionEvents.current;
      if (event is PeerConnected) {
        if (event.firstContact) await connection.acceptPeer();
        break;
      }
    }
    return (
      raw: raw,
      events: events,
      close: () async {
        await raw.close();
        // The app's side has ended too when it returns.
        while (await connectionEvents.moveNext()) {}
        await listen.close();
      },
    );
  }

  /// The next message of [kind] that the raw side gets.
  Future<Envelope> next(StreamIterator<LocalEvent> events, Kind kind) async {
    while (await events.moveNext().timeout(const Duration(seconds: 10))) {
      if (events.current case LocalMessage(:final message)) {
        final envelope = decodeMessage(message);
        if (envelope.kind == kind) return envelope;
        if (envelope.kind == Kind.error) {
          fail('got ${decodeBody(Kind.error, envelope.body)}');
        }
      }
    }
    fail('no $kind');
  }

  Future<String> errorCode(StreamIterator<LocalEvent> events) async {
    while (await events.moveNext().timeout(const Duration(seconds: 10))) {
      if (events.current case LocalMessage(:final message)) {
        final envelope = decodeMessage(message);
        if (envelope.kind == Kind.error) {
          return (decodeBody(Kind.error, envelope.body)!
                  as Map<String, Object?>)['code']!
              as String;
        }
        if (envelope.kind == Kind.proposalReply) fail('got a reply');
      }
    }
    fail('no error');
  }

  test('a proposal for a shared record is shown, and accepting it changes '
      'the record and replies ACCEPTED', () async {
    final app = await owner();
    final id = newRecordId();
    await app.node.create(id, memo, const {'text': 'hello', 'note': ''});
    shared.add((c.hex, id));
    final peer = await connectTo(app, proposals: handlers);
    final proposalId = newRecordId();
    peer.raw.send(await proposal(id, proposalId, 'changed'));
    while (shown.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    final open = shown.single;
    expect(open.sender, c.hex);
    expect(open.proposalId, proposalId);
    expect(open.id, id);
    expect(open.version, 1);
    expect(open.fields.single.name, 'text');
    expect(open.fields.single.value, 'changed');
    expect(open.fields.single.shown, isTrue);
    expect((await app.node.proposals(handlers)).single.proposalId, proposalId);

    final value = await app.node.answerProposal(
      c.hex,
      proposalId,
      accepted: true,
      handlers: handlers,
    );
    expect(value, {'text': 'changed', 'note': ''});
    final reply = await next(peer.events, Kind.proposalReply);
    final body =
        decodeBody(Kind.proposalReply, reply.body)! as Map<String, Object?>;
    expect(body['answer'], 'ACCEPTED');
    expect(body['proposal_id'], proposalId);
    expect(await app.node.proposals(handlers), isEmpty);
    await peer.close();
  });

  test('without the handlers, or for a record not shared, a proposal is '
      'not taken', () async {
    final app = await owner();
    final id = newRecordId();
    await app.node.create(id, memo, const {'text': 'hello', 'note': ''});
    var peer = await connectTo(app);
    peer.raw.send(await proposal(id, newRecordId(), 'changed'));
    expect(await errorCode(peer.events), 'PROPOSALS_NOT_TAKEN');
    await peer.close();

    peer = await connectTo(app, proposals: handlers);
    peer.raw.send(await proposal(id, newRecordId(), 'changed'));
    expect(await errorCode(peer.events), 'PROPOSALS_NOT_TAKEN');
    expect(shown, isEmpty);
    await peer.close();
  });

  test('a reply to a proposer that is gone goes in its next connection, and '
      'a repeat gets the answer again', () async {
    final app = await owner();
    final id = newRecordId();
    await app.node.create(id, memo, const {'text': 'hello', 'note': ''});
    shared.add((c.hex, id));
    var peer = await connectTo(app, proposals: handlers);
    final proposalId = newRecordId();
    final otherId = newRecordId();
    final message = await proposal(id, proposalId, 'changed');
    peer.raw.send(message);
    peer.raw.send(await proposal(id, otherId, 'other'));
    while (shown.length < 2) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await peer.close();

    for (final pid in [proposalId, otherId]) {
      expect(
        await app.node.answerProposal(
          c.hex,
          pid,
          accepted: false,
          handlers: handlers,
        ),
        isNull,
      );
      answers[(c.hex, pid)] = (accepted: false, id: id, version: 1);
    }
    peer = await connectTo(app, proposals: handlers);
    final replied = <Object?>{};
    for (var i = 0; i < 2; i++) {
      final reply = await next(peer.events, Kind.proposalReply);
      final body =
          decodeBody(Kind.proposalReply, reply.body)! as Map<String, Object?>;
      expect(body['answer'], 'DECLINED');
      replied.add(body['proposal_id']);
    }
    expect(replied, {proposalId, otherId});
    peer.raw.send(message);
    final reply = await next(peer.events, Kind.proposalReply);
    expect(
      (decodeBody(Kind.proposalReply, reply.body)!
          as Map<String, Object?>)['answer'],
      'DECLINED',
    );
    await peer.close();
  });

  test('a proposal whose record is no longer shared is dropped', () async {
    final app = await owner();
    final id = newRecordId();
    await app.node.create(id, memo, const {'text': 'hello', 'note': ''});
    shared.add((c.hex, id));
    final peer = await connectTo(app, proposals: handlers);
    final proposalId = newRecordId();
    final answeredId = newRecordId();
    peer.raw.send(await proposal(id, proposalId, 'changed'));
    peer.raw.send(await proposal(id, answeredId, 'answered'));
    while (shown.length < 2) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await peer.close();
    // An answer that reached the app's records on another device ends the
    // proposal here.
    answers[(c.hex, answeredId)] = (accepted: true, id: id, version: 1);
    expect(
      [for (final p in await app.node.proposals(handlers)) p.proposalId],
      [proposalId],
    );
    shared.clear();
    expect(await app.node.proposals(handlers), isEmpty);
    await expectLater(
      app.node.answerProposal(
        c.hex,
        proposalId,
        accepted: false,
        handlers: handlers,
      ),
      throwsStateError,
    );
  });

  test('a proposal taken on one device is shown on the other, where the '
      'user answers it', () async {
    final first = await owner();
    final second = await owner(b);
    // The second device joins the set of the first.
    final listener = await first.node.listen(
      handlers: first.handlers,
      address: loopback,
      join: true,
    );
    final accepted = listener.connections.first;
    final joining = await second.node.connectToCode(
      listener.code,
      handlers: second.handlers,
      join: true,
    );
    final member = await accepted;
    final memberEvents = StreamIterator(member.events);
    while (await memberEvents.moveNext()) {
      if (memberEvents.current is JoinRequested) break;
    }
    await member.acceptJoin();
    await joining.events.firstWhere((e) => e is Joined);
    await joining.close();
    while (await memberEvents.moveNext()) {}
    await listener.close();

    final id = newRecordId();
    await first.node.create(id, memo, const {'text': 'hello', 'note': ''});
    shared.add((c.hex, id));
    final peer = await connectTo(first, proposals: handlers);
    final proposalId = newRecordId();
    peer.raw.send(await proposal(id, proposalId, 'changed'));
    while (shown.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await peer.close();
    shown.clear();

    // The devices of the set merge: the second shows the proposal.
    final siblingListener = await second.node.listen(
      handlers: second.handlers,
      proposals: handlers,
      address: loopback,
    );
    final siblingAccepted = siblingListener.connections.first;
    final near = await first.node.connect(
      addresses: [loopback],
      port: siblingListener.port,
      handlers: first.handlers,
      proposals: handlers,
      expectedKey: second.node.publicKey,
    );
    await siblingAccepted;
    final end = DateTime.now().add(const Duration(seconds: 10));
    while (shown.isEmpty && DateTime.now().isBefore(end)) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await near.close();
    await siblingListener.close();
    expect(shown.single.proposalId, proposalId);
    expect(shown.single.fields.single.value, 'changed');

    expect(
      await second.node.answerProposal(
        c.hex,
        proposalId,
        accepted: true,
        handlers: handlers,
      ),
      {'text': 'changed', 'note': ''},
    );
    // The reply goes from the second device, when the proposer connects.
    final again = await connectTo(second, proposals: handlers);
    final reply = await next(again.events, Kind.proposalReply);
    expect(reply.sender, b.public);
    expect(
      (decodeBody(Kind.proposalReply, reply.body)!
          as Map<String, Object?>)['answer'],
      'ACCEPTED',
    );
    await again.close();
  });

  test('a forwarded proposal waits unshown for its share, until the holding '
      'time has passed', () async {
    var later = Duration.zero;
    final first = await owner();
    final second = await owner(b, () => DateTime.now().add(later));
    // The second device joins the set of the first.
    final listener = await first.node.listen(
      handlers: first.handlers,
      address: loopback,
      join: true,
    );
    final accepted = listener.connections.first;
    final joining = await second.node.connectToCode(
      listener.code,
      handlers: second.handlers,
      join: true,
    );
    final member = await accepted;
    final memberEvents = StreamIterator(member.events);
    while (await memberEvents.moveNext()) {
      if (memberEvents.current is JoinRequested) break;
    }
    await member.acceptJoin();
    await joining.events.firstWhere((e) => e is Joined);
    await joining.close();
    while (await memberEvents.moveNext()) {}
    await listener.close();

    final soon = newRecordId();
    final never = newRecordId();
    for (final id in [soon, never]) {
      await first.node.create(id, memo, const {'text': 'hello', 'note': ''});
      shared.add((c.hex, id));
    }
    final peer = await connectTo(first, proposals: handlers);
    final soonId = newRecordId();
    final neverId = newRecordId();
    peer.raw.send(await proposal(soon, soonId, 'soon'));
    peer.raw.send(await proposal(never, neverId, 'never'));
    while (shown.length < 2) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await peer.close();
    shown.clear();

    // The second device has the records and the proposals, but not yet the
    // app's shares of them.
    final sharedThere = <(String, String)>{};
    final asked = <String>{};
    final ProposalHandlers lagging = (
      mayPropose: (sender, id) async {
        asked.add(id);
        return sharedThere.contains((sender, id));
      },
      answerOf: handlers.answerOf,
      onProposal: handlers.onProposal,
    );
    final siblingListener = await second.node.listen(
      handlers: second.handlers,
      proposals: lagging,
      address: loopback,
    );
    final siblingAccepted = siblingListener.connections.first;
    final near = await first.node.connect(
      addresses: [loopback],
      port: siblingListener.port,
      handlers: first.handlers,
      proposals: handlers,
      expectedKey: second.node.publicKey,
    );
    await siblingAccepted;
    final end = DateTime.now().add(const Duration(seconds: 10));
    while (asked.length < 2 && DateTime.now().isBefore(end)) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await near.close();
    await siblingListener.close();
    expect(asked, {soon, never});
    expect(shown, isEmpty);
    expect(await second.node.proposals(lagging), isEmpty);

    // The share arrives: the proposal shows.
    sharedThere.add((c.hex, soon));
    expect(
      [for (final p in await second.node.proposals(lagging)) p.proposalId],
      [soonId],
    );
    // The other share does not come within the holding time.
    later = const Duration(days: 15);
    expect(
      [for (final p in await second.node.proposals(lagging)) p.proposalId],
      [soonId],
    );
    sharedThere.add((c.hex, never));
    expect(
      [for (final p in await second.node.proposals(lagging)) p.proposalId],
      [soonId],
    );
  });

  test('a proposal of a list element is shown as a value the device cannot '
      'show, and cannot be accepted there', () async {
    final store = MemoryStore();
    final app = App(
      await AxtNode.open(
        store: store,
        signingSeed: a.seed,
        manifest: {
          ...manifestOfNotes('Notes'),
          'sends': [
            {
              'type': note.name,
              'min_version': 1,
              'max_version': null,
              'proposals': true,
            },
          ],
        },
        readers: [note],
      ),
      store,
    );
    final id = newRecordId();
    final r1 = newRecordId();
    await app.node.create(id, note, {
      'text': 't',
      'links': [relation(r1, recordTarget(newRecordId(), null))],
    });
    shared.add((c.hex, id));
    final peer = await connectTo(app, proposals: handlers);
    final proposalId = newRecordId();
    final items =
        (note.schema.fields.firstWhere((f) => f.name == 'links').schema
                as ArraySchema)
            .items;
    // The proposer asks to take the relation out of the list.
    peer.raw.send(
      await signed(c, Kind.proposal, 'axt.Proposal', {
        'to': a.public,
        'proposal_id': proposalId,
        'fields': [
          {
            'name': 'links/$r1',
            'schema': crc64ToBytes(note.schema.crc64),
            'value': encodeElementPart(items, null),
          },
        ],
      }, id: id),
    );
    while (shown.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    await peer.close();
    final field = shown.single.fields.single;
    expect(field.name, 'links/$r1');
    expect(field.shown, isFalse);
    expect(field.value, isNull);
    await expectLater(
      app.node.answerProposal(
        c.hex,
        proposalId,
        accepted: true,
        handlers: handlers,
      ),
      throwsStateError,
    );
    expect(
      await app.node.answerProposal(
        c.hex,
        proposalId,
        accepted: false,
        handlers: handlers,
      ),
      isNull,
    );
  });
}
