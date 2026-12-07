part of 'node.dart';

/// One proposed field of a [Proposal]: its [name], as `spec/shares.md`,
/// section 13.1, writes it, and its [value] read with the app's type of the
/// record, when the device can show it ([shown]); a value it cannot show,
/// such as one of a field that the app's type lacks or a part of an element
/// (section 20.1), is null and bars accepting the proposal on this device
/// (section 15.1).
final class ProposedField {
  const ProposedField(this.name, this.value, {required this.shown});

  final String name;
  final Object? value;
  final bool shown;
}

/// An open proposal of another app for a record of the app
/// (`spec/shares.md`, sections 12 to 15): the proposer as the app knows it
/// ([sender], as in [RecordChange.sender]), the proposal's id, the record's
/// [id], the [version] of the record that the proposer held, and the
/// proposed [fields].
final class Proposal {
  Proposal({
    required this.sender,
    required this.proposalId,
    required this.id,
    required this.version,
    required List<ProposedField> fields,
  }) : fields = List.unmodifiable(fields);

  final String sender;
  final String proposalId;
  final String id;

  /// The version the proposer held; the record may have changed since
  /// (section 15.3).
  final int version;
  final List<ProposedField> fields;
}

/// The app's handlers of the proposals of other apps for its records
/// (`spec/shares.md`, sections 12 to 15), as in [AxtNode.listen].
///
/// - [mayPropose]: whether the app shares the record [id] with the app of
///   [sender], or holds that app as one of its own user (section 12.2).
/// - [answerOf]: the answer that the app's records hold to the proposal
///   [proposalId] of [sender], with the record's id and version that the
///   proposal named, or null (section 15.1).
/// - [onProposal]: a new open proposal to show to the user (section 15.1).
///
/// They run inside the library's transaction, like [RecordHandlers].
typedef ProposalHandlers = ({
  Future<bool> Function(String sender, String id) mayPropose,
  Future<({bool accepted, String id, int version})?> Function(
    String sender,
    String proposalId,
  )
  answerOf,
  Future<void> Function(Proposal proposal) onProposal,
});

/// The owner's side of proposals (`spec/shares.md`, sections 13 to 17).
extension _OwnerProposals on AxtNode {
  /// The types for which the app's manifest takes proposals (section 12.2).
  Set<String> get _proposalTypes {
    final sends = _manifest['sends'];
    if (sends is! List<Object?>) return const {};
    return {
      for (final e in sends.cast<Map<String, Object?>>())
        if (e['proposals'] == true) e['type']! as String,
    };
  }

  /// A `PROPOSAL` that the app of [sender] sent the app itself in a live
  /// connection (sections 13.3 and 13.4): what goes back to it, and what
  /// goes to the siblings. Without [handlers] the app takes no proposals.
  /// Runs in the caller's transaction.
  Future<({List<Uint8List> replies, List<_ToSibling> forwards})>
  _proposalOfOther(
    Uint8List message,
    String sender,
    ProposalHandlers? handlers,
  ) async {
    final envelope = decodeMessage(message);
    final signer = _hex(envelope.sender);
    final receiver = await _receiver();
    final known = receiver.senderOf(signer);
    final device = await _set();
    String? proposalId;
    try {
      final body =
          decodeBody(Kind.proposal, envelope.body)! as Map<String, Object?>;
      proposalId = body['proposal_id']! as String;
    } on Object {
      proposalId = null;
    }
    final answer = handlers == null || proposalId == null
        ? null
        : await handlers.answerOf(sender, proposalId);
    final ref = envelope.record;
    final key = ref == null ? null : uuidKey(ref.id);
    final held = key == null ? null : device.records[key];
    final shared =
        handlers != null &&
        held != null &&
        !held.state.deleted &&
        await handlers.mayPropose(sender, ref!.id);
    final open = <OpenProposal>[];
    for (final kept in device.keptProposals()) {
      final inner = decodeMessage(kept);
      if (receiver.senderOf(_hex(inner.sender))?.name != sender) continue;
      final body =
          decodeBody(Kind.proposal, inner.body)! as Map<String, Object?>;
      final fields = (body['fields']! as List<Object?>)
          .cast<Map<String, Object?>>();
      open.add(
        OpenProposal(
          receiver: sender,
          proposalId: body['proposal_id']! as String,
          id: inner.record!.id,
          version: inner.record!.version,
          valueBytes: fields.fold(
            0,
            (n, f) => n + (f['value']! as Uint8List).length,
          ),
          message: kept,
          signer: inner.sender,
          fields: fields,
        ),
      );
    }
    final owner = await ProposalOwner.start(
      seed: _seed,
      siblings: device.siblings.toSet(),
      proposals: handlers == null ? const {} : _proposalTypes,
      schemas: device.schemaTexts,
      receivers: [
        if (known != null)
          ProposalReceiver(
            sender,
            current: known.current,
            removed: known.removed,
            links: true,
          ),
      ],
      records: [
        if (held != null)
          OwnRecord(
            id: ref!.id,
            type: held.type,
            version: ref.version,
            deleted: held.state.deleted,
            value: {},
            shared: shared ? {sender} : {},
          ),
      ],
      readers: _readers,
      open: open,
      answers: [
        if (answer != null)
          ProposalAnswer(
            sender,
            proposalId!,
            answer.accepted ? 'ACCEPTED' : 'DECLINED',
            answer.id,
            answer.version,
          ),
      ],
      stops: const [],
    );
    final result = await owner.receive(message);
    switch (result.result) {
      case 'taken' || 'replaced':
        final forwards = await _setStep((device, _) async {
          device.meet(signer);
          final shareSent = await device.share(ref!.id, signer, true);
          final did = await device.take(message, null);
          device.dropAppAcks();
          return [...shareSent, ...did.sent];
        });
        if (result.result == 'taken') {
          await _rememberShown(await _set(), {'$signer/$proposalId'});
          await handlers!.onProposal(
            _proposalFrom(await _set(), message, sender),
          );
        }
        return (replies: result.replies, forwards: forwards);
      case 'repeat' when answer != null:
        // The answer reached the app's records; a proposal kept from a
        // forward ends with it (section 17.1).
        final forwards = await _setStep((device, _) async {
          device.meet(signer);
          return device.answeredProposal(
            signer,
            proposalId!,
            answer.accepted ? 'ACCEPTED' : 'DECLINED',
          );
        });
        return (replies: result.replies, forwards: forwards);
      default:
        return (replies: result.replies, forwards: const <_ToSibling>[]);
    }
  }

  /// The kept proposals that the app was shown, as `signer/proposal id`
  /// (sections 15.4 and 17.1).
  Future<Set<String>> _shownProposals() async {
    final stored = await _store.read('shownproposals');
    return stored == null
        ? {}
        : (_decode(stored)! as List<Object?>).cast<String>().toSet();
  }

  /// Adds [shown] to the proposals that the app was shown, and forgets
  /// those [device] no longer keeps.
  Future<void> _rememberShown(SetDevice device, Set<String> shown) async {
    final kept = {
      for (final message in device.keptProposals()) _proposalKey(message),
    };
    final all = (await _shownProposals())
      ..addAll(shown)
      ..retainAll(kept);
    await _store.write('shownproposals', _encode(all.toList()..sort()));
  }

  /// The kept `PROPOSAL` [message] as `signer/proposal id`.
  static String _proposalKey(Uint8List message) {
    final envelope = decodeMessage(message);
    final body =
        decodeBody(Kind.proposal, envelope.body)! as Map<String, Object?>;
    return '${_hex(envelope.sender)}/${body['proposal_id']}';
  }

  /// Shows the app each kept proposal that it was not shown yet and that a
  /// merge with a sibling made showable: its record is there on [device]
  /// and shared with the proposer, and the app holds no answer to it
  /// (section 17.1). Nothing goes to the proposer. Runs in the caller's
  /// transaction.
  Future<void> _showMerged(SetDevice device, ProposalHandlers handlers) async {
    final receiver = await _receiver();
    final shown = await _shownProposals();
    final now = <String>{};
    for (final message in device.keptProposals()) {
      final key = _proposalKey(message);
      final envelope = decodeMessage(message);
      final held = device.records[uuidKey(envelope.record!.id)];
      final sender = receiver.senderOf(_hex(envelope.sender))?.name;
      if (shown.contains(key) ||
          held == null ||
          held.state.deleted ||
          sender == null) {
        continue;
      }
      final proposal = _proposalFrom(device, message, sender);
      if (await handlers.answerOf(sender, proposal.proposalId) != null ||
          !await handlers.mayPropose(sender, proposal.id)) {
        continue;
      }
      now.add(key);
      await handlers.onProposal(proposal);
    }
    if (now.isNotEmpty) await _rememberShown(device, now);
  }

  /// The kept `PROPOSAL` [message] of the app of [sender] as the app sees
  /// it (section 15.1).
  Proposal _proposalFrom(SetDevice device, Uint8List message, String sender) {
    final envelope = decodeMessage(message);
    final body =
        decodeBody(Kind.proposal, envelope.body)! as Map<String, Object?>;
    final ref = envelope.record!;
    final type = device.records[uuidKey(ref.id)]?.type;
    final reader = type == null ? null : _typeNamed(device, type)?.schema;
    ProposedField field(Map<String, Object?> f) {
      final name = f['name']! as String;
      final text = device.schemaText(_hex(f['schema']! as Uint8List));
      final writer = text == null ? null : parseTypeSchema(text);
      final written = writer is RecordSchema && writer.fullName == type
          ? writer.fields.where((w) => w.name == name).firstOrNull
          : null;
      final read = reader?.fields.where((r) => r.name == name).firstOrNull;
      if (written == null || read == null) {
        return ProposedField(name, null, shown: false);
      }
      try {
        final value = AvroCodec(
          writer: written.schema,
          reader: read.schema,
        ).decode(f['value']! as Uint8List);
        return ProposedField(name, value, shown: true);
      } on Object {
        return ProposedField(name, null, shown: false);
      }
    }

    return Proposal(
      sender: sender,
      proposalId: body['proposal_id']! as String,
      id: ref.id,
      version: ref.version,
      fields: [
        for (final f in (body['fields']! as List<Object?>))
          field(f! as Map<String, Object?>),
      ],
    );
  }

  /// The kept proposals that the app still shows, with the keys that
  /// signed them. One whose answer the app's records hold ends; one the app
  /// was shown whose record is gone or no longer shared with its proposer is
  /// dropped without a reply (section 15.4); one the app was never shown
  /// waits, unshown, for its record or its share until the holding time
  /// has passed since the device took it (section 17.1).
  Future<List<(String, Proposal)>> _openProposals(
    ProposalHandlers handlers,
  ) async {
    final receiver = await _receiver();
    final shown = await _shownProposals();
    final open = <(String, Proposal)>[];
    final ended = <(String, String, String?)>[];
    final waiting = <(String, String)>[];
    final device = await _set();
    for (final message in device.keptProposals()) {
      final envelope = decodeMessage(message);
      final signer = _hex(envelope.sender);
      final sender = receiver.senderOf(signer)?.name;
      final proposal = sender == null
          ? null
          : _proposalFrom(device, message, sender);
      if (proposal == null) continue;
      final answer = await handlers.answerOf(sender!, proposal.proposalId);
      final held = device.records[uuidKey(proposal.id)];
      if (answer != null) {
        ended.add((
          signer,
          proposal.proposalId,
          answer.accepted ? 'ACCEPTED' : 'DECLINED',
        ));
      } else if (held != null &&
          !held.state.deleted &&
          await handlers.mayPropose(sender, proposal.id)) {
        open.add((signer, proposal));
      } else if (shown.contains(_proposalKey(message))) {
        ended.add((signer, proposal.proposalId, null));
      } else {
        waiting.add((signer, proposal.proposalId));
      }
    }
    if (ended.isNotEmpty || waiting.isNotEmpty) {
      _toSiblings(
        await _setStep((device, _) async {
          final sent = <Uint8List>[];
          for (final (signer, proposalId, answer) in ended) {
            if (answer == null) {
              device.dropProposal(signer, proposalId);
            } else {
              sent.addAll(
                await device.answeredProposal(signer, proposalId, answer),
              );
            }
          }
          for (final (signer, proposalId) in waiting) {
            if (device.keptLong(signer, proposalId)) {
              device.dropProposal(signer, proposalId);
            }
          }
          return sent;
        }),
      );
    }
    await _rememberShown(await _set(), {
      for (final (signer, p) in open) '$signer/${p.proposalId}',
    });
    return open;
  }

  /// Sends [reply], a `PROPOSAL_REPLY`, in an open live connection with the
  /// device it goes to, or keeps it for the next one (section 17.1).
  Future<void> _sendReply(String to, Uint8List reply) async {
    final connection = _connections
        .where(
          (c) =>
              !c._sibling &&
              !c._ended &&
              c._peer != null &&
              _hex(c._peer!) == to &&
              (c._live?.hasPeerManifest ?? false),
        )
        .lastOrNull;
    if (connection != null) {
      connection._local.send(reply);
      return;
    }
    final key = 'reply/$to';
    final stored = await _store.read(key);
    await _store.write(
      key,
      _encode([
        ...?(stored == null ? null : _decode(stored)! as List<Object?>),
        reply,
      ]),
    );
  }

  /// The replies kept for the device [peer], taken from the store.
  Future<List<Uint8List>> _repliesFor(String peer) async {
    final key = 'reply/$peer';
    final stored = await _store.read(key);
    if (stored == null) return const [];
    await _store.delete(key);
    return (_decode(stored)! as List<Object?>).cast<Uint8List>();
  }
}
