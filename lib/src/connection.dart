part of 'node.dart';

/// What happens in an [AxtConnection], for the app to show or answer.
/// Records do not come here: they go through `onRecord`, inside the
/// store's transaction.
sealed class ConnectionEvent {
  const ConnectionEvent();
}

/// Both `HELLO` frames are verified: the other app proved [key]. A
/// [firstContact] waits for [AxtConnection.acceptPeer] or
/// [AxtConnection.close] after the app has asked its user, with the
/// [shortFingerprint]; until then nothing of the other app is processed.
final class PeerConnected extends ConnectionEvent {
  const PeerConnected(this.key, this.shortFingerprint, this.firstContact);

  final Uint8List key;
  final String shortFingerprint;
  final bool firstContact;
}

/// The other app's `MANIFEST` arrived; [appName] is its name, or null for
/// a manifest that is not valid. Once the key is accepted, the app can
/// offer.
final class ManifestReceived extends ConnectionEvent {
  const ManifestReceived(this.appName);

  final String? appName;
}

/// An offer of the other app waits for the user: [AxtConnection.answerOffer]
/// answers it. [types] are the types the app could take, each with the
/// number of records the other app has of it.
final class OfferWaiting extends ConnectionEvent {
  OfferWaiting(this.offerId, List<OfferedType> types)
    : types = List.unmodifiable(types);

  final String offerId;
  final List<OfferedType> types;
}

/// The other app answered the app's own offer [offerId].
final class OfferAnswered extends ConnectionEvent {
  OfferAnswered(
    this.offerId,
    List<String> accepted,
    Map<String, String> declined,
  ) : accepted = List.unmodifiable(accepted),
      declined = Map.unmodifiable(declined);

  final String offerId;

  /// The full names of the types it takes.
  final List<String> accepted;

  /// The full names of the types it declined, with the reason of each.
  final Map<String, String> declined;
}

/// The other app acknowledged records the app sent.
final class RecordsAcknowledged extends ConnectionEvent {
  RecordsAcknowledged(List<({String id, int version, Outcome outcome})> records)
    : records = List.unmodifiable(records);

  final List<({String id, int version, Outcome outcome})> records;
}

/// The other app reported an error about one of the app's messages, with
/// the error [code] of `spec/protocol.md`, section 8.2.
final class ErrorReceived extends ConnectionEvent {
  const ErrorReceived(this.code);

  final String code;
}

/// A new device asks to join the app's set, on a join listener: the app
/// asks its user, with the [shortFingerprint] of its [key], to compare
/// with the one the new device shows, and answers by
/// [AxtConnection.acceptJoin] or [AxtConnection.rejectJoin].
final class JoinRequested extends ConnectionEvent {
  const JoinRequested(this.key, this.shortFingerprint);

  final Uint8List key;
  final String shortFingerprint;
}

/// The app joined the set of the device whose code it scanned; the
/// connection goes on between two devices of the set.
final class Joined extends ConnectionEvent {
  const Joined();
}

/// The join did not happen: the member declined or rejected it, or its
/// chain does not add this device. The app took nothing of it.
final class JoinRejected extends ConnectionEvent {
  const JoinRejected(this.reason);

  final String reason;
}

/// Another device of the set removed the app's own key: the app signs
/// nothing more and the connection ends (`spec/keys.md`, section 5.3).
/// [AxtNode.isRemoved] answers true from now on.
final class RemovedFromSet extends ConnectionEvent {
  const RemovedFromSet();
}

/// The connection ended; no event follows.
final class ConnectionEnded extends ConnectionEvent {
  const ConnectionEnded(this.reason);

  final String reason;
}

/// The app's handlers of the records it receives in a connection, as in
/// [AxtNode.apply].
///
/// They run inside the library's transaction, one message at a time: a
/// handler that awaits a method of the same connection waits for itself.
typedef RecordHandlers = ({
  Future<void> Function(RecordChange change) onRecord,
  Future<Map<String, Object?>?> Function(String sender, String id) currentValue,
});

/// A server on the local network: it listens while the app shows its code
/// or advertises itself (`spec/transports.md`, section 4.1).
final class AxtListener {
  AxtListener._(this._local, this._advertising, this.connections, this.code);

  AxtNode? _node;

  final LocalListener _local;
  final Advertising? _advertising;

  /// The connections of the apps that connect to it.
  final Stream<AxtConnection> connections;

  /// The TCP port it listens on, for the app's code.
  int get port => _local.port;

  /// The code to show while it listens, with the addresses it listens on;
  /// a join code for a listener of [AxtNode.listen] with `join`. The app
  /// adds the relay with its encryption key where it has one.
  final QrPayload code;

  /// Stops listening and advertising; open connections stay.
  Future<void> close() async {
    _node?._listeners.remove(this);
    await _advertising?.stop();
    await _local.close();
  }
}

/// One live connection with one other app (`spec/protocol.md`).
final class AxtConnection {
  AxtConnection._(
    this._node,
    this._local,
    this._handlers, {
    this._proposals,
    _JoinCode? joinCode,
    Uint8List? joinTo,
  }) : _joinCode = joinCode,
       _joinTo = joinTo,
       _joinWaits = joinCode != null || joinTo != null {
    _node._connections.add(this);
    _local.events.listen(
      (event) => _queue = _queue.then((_) => _on(event)),
      onDone: () => _queue = _queue.then((_) => _end('the connection ended')),
    );
  }

  final AxtNode _node;
  final LocalConnection _local;
  final RecordHandlers _handlers;
  final ProposalHandlers? _proposals;
  final StreamController<ConnectionEvent> _events = StreamController();
  Future<void> _queue = Future.value();
  LiveApp? _live;
  Uint8List? _peer;
  bool _accepted = false;
  bool _ended = false;
  final List<Uint8List> _held = [];
  final List<Uint8List> _chainRun = [];
  bool _announced = false;

  /// Whether the other end is another device of the app's own set.
  bool _sibling = false;

  /// Whether the exchange of the set with the sibling has begun, after its
  /// valid `MANIFEST` (`spec/sync.md`, section 13.1).
  bool _siblingOpen = false;

  /// Whether the app was told the other app's name.
  bool _nameShown = false;

  Timer? _manifestTimer;

  /// Closes the connection unless the other app's valid `MANIFEST` comes
  /// within `protocol.manifest_wait` (`spec/protocol.md`, section 12).
  void _awaitManifest() {
    _manifestTimer?.cancel();
    _manifestTimer = Timer(
      Duration(seconds: limit('protocol.manifest_wait')),
      () => _queue = _queue.then((_) {
        if (_nameShown) return null;
        return _close('no manifest of the other app in time');
      }),
    );
  }

  void _showName(String? appName) {
    if (appName != null) _manifestTimer?.cancel();
    if (_nameShown) return;
    _nameShown = appName != null;
    _events.add(ManifestReceived(appName));
  }

  late final _NodeRecords _records = _NodeRecords(_node, _handlers);
  late Uint8List _manifestBody;

  /// On a join listener: the code's state.
  final _JoinCode? _joinCode;

  /// For a new device: the key of the member whose join code it scanned.
  final Uint8List? _joinTo;

  /// Whether the join is not answered yet; until then neither device
  /// sends its chain or its `MANIFEST` (`spec/protocol.md`, section 3.3).
  bool _joinWaits;

  /// The checked `DEVICE_JOIN` whose question waits for the user.
  Uint8List? _asked;

  /// The chain the member answers with, as it arrives.
  final List<Uint8List> _joinChain = [];

  /// How many messages of a first contact are kept until its user decides
  /// (`spec/keys.md`, section 3.2); later ones are dropped.
  static const int heldMessages = 256;

  /// What happens in the connection, until [ConnectionEnded].
  Stream<ConnectionEvent> get events => _events.stream;

  /// The other app's key, once its `HELLO` is verified.
  Uint8List? get peer => _peer;

  Future<void> _on(LocalEvent event) async {
    if (_ended) return;
    await _guarded(() async {
      switch (event) {
        case LocalOpened(:final key):
          await _opened(key);
        case LocalMessage(:final message):
          await _message(message);
        case LocalTooLarge(:final hash):
          final error = await _live?.tooLarge(hash);
          if (error != null) _local.send(error);
        case LocalClosed(:final reason):
          if (_chainRun.isNotEmpty && _live != null) await _takeChainRun();
          await _end(reason);
      }
    });
  }

  /// Runs [step]; when it fails, the connection closes. A message the app
  /// could not take stays unacknowledged; the other app sends it again in a
  /// later connection.
  Future<void> _guarded(Future<void> Function() step) async {
    try {
      await step();
    } on Object catch (e) {
      await _close('the message could not be processed: $e');
    }
  }

  Future<void> _opened(Uint8List key) async {
    _peer = key;
    final node = _node;
    if (await node.isRemoved()) {
      await _close('this device was removed from its set');
      return;
    }
    final receiver = await node._receiver();
    final own = await node._ownSet();
    final hex = _hex(key);
    final sibling = _sibling = own.current.contains(hex);
    final state = sibling ? KeyState.current : receiver.stateOf(hex);
    if (state == KeyState.removed || own.removed.contains(hex)) {
      await _close('the other app is a removed key');
      return;
    }
    // The key of another device of the set needs no confirmation.
    _accepted = state == KeyState.current || _joinWaits;
    // An unknown key is a first contact only if its chain does not place
    // it (keys.md, section 5.5): it is announced after the chain.
    _announced = _accepted;
    final manifest = _manifestBody = AvroCodec(
      writer: axtSchema('axt.Manifest'),
    ).encodeSingleObject(await node._transaction(node._revisedManifest));
    _live = await LiveApp.open(
      seed: node._seed,
      manifestBody: manifest,
      formats: (node._manifest['formats']! as List<Object?>).cast<int>(),
      readers: node._readers,
      userTakes: const {},
      peer: key,
      receiver: receiver,
      records: _records,
      askUser: true,
    );
    if (_announced) {
      _events.add(PeerConnected(key, shortFingerprint(key), false));
    }
    if (_joinTo case final member?) {
      await _sendJoin(member);
    } else if (!_joinWaits) {
      _awaitManifest();
      await _sendStart();
    }
  }

  /// The first messages of the app (`spec/protocol.md`, section 3.1): its
  /// chain where it is due, and its `MANIFEST`.
  Future<void> _sendStart({bool wholeChain = false}) async {
    final node = _node;
    final chain = await node._transaction(
      () async =>
          wholeChain ? await node._ownChain() : await node._chainFor(_peer!),
    );
    chain.forEach(_local.send);
    _local.send(await node._signLive(Kind.manifest, null, _manifestBody));
  }

  /// The new device asks the member [member] to add it
  /// (`spec/keys.md`, section 5.2, step 3).
  Future<void> _sendJoin(Uint8List member) async {
    final node = _node;
    final proof = await ed25519.sign(
      node._seed,
      deviceAddProofBytes(member, node.publicKey),
    );
    final body = AvroCodec(writer: axtSchema('axt.DeviceJoin'))
        .encodeSingleObject({'to': member, 'proof': proof});
    _local.send(await node._signLive(Kind.deviceJoin, null, body));
  }

  Future<void> _message(Uint8List message) async {
    if (_joinCode != null && await _onDeviceJoin(message)) return;
    if (_joinTo != null && _joinWaits) {
      await _whileJoining(message);
      return;
    }
    if (_joinWaits) return;
    if (_isChange(message)) {
      _chainRun.add(message);
      return;
    }
    if (_chainRun.isNotEmpty) await _takeChainRun();
    if (_ended) return;
    if (!_announced && !await _announce()) return;
    if (!_accepted) {
      await _peekManifest(message);
      if (_held.length < heldMessages) _held.add(message);
      return;
    }
    await _process(message);
  }

  static bool _isChange(Uint8List message) {
    try {
      final kind = decodeMessage(message).kind;
      return kind == Kind.deviceAdd || kind == Kind.deviceRemove;
    } on AxtException {
      return false;
    }
  }

  /// Takes the run of additions and removals that came before the message
  /// of another kind as one chain: those of the app's own set for the set,
  /// the others for the senders it knows (`spec/keys.md`, section 5.5).
  Future<void> _takeChainRun() async {
    final run = List.of(_chainRun);
    _chainRun.clear();
    final node = _node;
    final live = _live!;
    final (own, received) = await node._transaction(() async {
      final own = await node._takeOwnChanges(run);
      final rest = [
        for (final message in run)
          if (!own.ofSet.contains(message)) message,
      ];
      Received? received;
      if (rest.isNotEmpty) {
        final receiver = await node._receiver();
        live.receiver = receiver;
        received = await live.receiveChain(rest);
        await node._saveSenders(receiver);
        _peerChain.addAll(rest);
        await _chainToSet();
      }
      return (own, received);
    });
    _sendForwards();
    if (own.removed) {
      node._endForRemoval();
      return;
    }
    received?.replies.forEach(_local.send);
    if (received?.close ?? false) {
      await _close('the other app is a removed key');
    }
  }

  /// The additions and removals of other apps that this connection
  /// brought and the app's set device has not taken yet.
  final List<Uint8List> _peerChain = [];

  /// Passes the chain messages of [_peerChain] whose signers are known
  /// senders to the set device, once the other app's key is accepted, and
  /// sends what it forwards after the commit (`spec/sync.md`, section
  /// 20.1). Runs in the caller's transaction.
  Future<void> _chainToSet() async {
    if (!_accepted) return;
    final node = _node;
    final receiver = await node._receiver();
    final taken = [
      for (final message in _peerChain)
        if (receiver.stateOf(_hex(decodeMessage(message).sender)) !=
            KeyState.unknown)
          message,
    ];
    _peerChain.clear();
    for (final message in taken) {
      _forwards.addAll(await node._takeOfOther(message, null));
    }
  }

  /// What the set device forwards once the transaction that made it ends.
  final List<_ToSibling> _forwards = [];

  /// Sends what the set device forwards.
  void _sendForwards() {
    _node._toSiblings(List.of(_forwards));
    _forwards.clear();
  }

  /// Tells the app who the other app is, after its chain; gives whether
  /// the connection goes on.
  Future<bool> _announce() async {
    _announced = true;
    final node = _node;
    final hex = _hex(_peer!);
    final own = await node._ownSet();
    final state = own.current.contains(hex)
        ? KeyState.current
        : (await node._receiver()).stateOf(hex);
    if (state == KeyState.removed || own.removed.contains(hex)) {
      await _close('the other app is a removed key');
      return false;
    }
    _accepted = state == KeyState.current;
    _sibling = own.current.contains(hex);
    _events.add(PeerConnected(_peer!, shortFingerprint(_peer!), !_accepted));
    return true;
  }

  /// Ends the connection because the app's own key was removed from its
  /// set: it sends nothing more, not even the acknowledgements.
  void _removed() {
    if (_ended) return;
    _events.add(const RemovedFromSet());
    unawaited(_local.close());
    unawaited(_end('this device was removed from its set'));
  }

  /// The member's part: a `DEVICE_JOIN` on a join listener, answered by
  /// `spec/keys.md`, section 5.2. Gives whether [message] was one.
  Future<bool> _onDeviceJoin(Uint8List message) async {
    final Envelope envelope;
    try {
      envelope = decodeMessage(message);
    } on AxtException {
      return false;
    }
    if (envelope.kind != Kind.deviceJoin) return false;
    final node = _node;
    final own = await node._ownSet();
    final JoinAction action;
    try {
      action = await answerDeviceJoin(
        message,
        member: node.publicKey,
        current: own.current,
        removed: own.removed,
        first: _joinCode!.first,
      );
    } on AxtException catch (e) {
      if (e.code == ErrorCode.deviceRejected) {
        _local.send(await _live!.error(message, ErrorCode.deviceRejected));
        await _close('the join was rejected');
      }
      return true;
    }
    switch (action) {
      case JoinAction.ignore:
        break;
      case JoinAction.sendChain:
        _joinCode.first ??= envelope.sender;
        await _joined(wholeChain: true);
      case JoinAction.ask:
        _joinCode.first ??= envelope.sender;
        // A repeat while the question is open leaves it open.
        if (_asked == null) {
          _asked = message;
          _events.add(
            JoinRequested(envelope.sender, shortFingerprint(envelope.sender)),
          );
        }
    }
    return true;
  }

  /// The two devices are of one set: the connection goes on with the first
  /// messages of `spec/protocol.md`, section 3.1.
  Future<void> _joined({bool wholeChain = false}) async {
    final first = _joinWaits;
    _joinWaits = false;
    _awaitManifest();
    _accepted = true;
    _sibling = true;
    if (first) {
      await _sendStart(wholeChain: wholeChain);
    } else {
      // A repeat of the DEVICE_JOIN is answered with the chain again.
      (await _node._ownChain()).forEach(_local.send);
    }
  }

  /// The member's user adds the device of a [JoinRequested]: the app signs
  /// its `DEVICE_ADD`, keeps it in its chain, and answers with the chain.
  Future<void> acceptJoin() => _queue = _queue.then((_) async {
    final asked = _asked;
    if (_ended || asked == null) return;
    _asked = null;
    final node = _node;
    final envelope = decodeMessage(asked);
    final join =
        decodeBody(Kind.deviceJoin, envelope.body)! as Map<String, Object?>;
    final body = AvroCodec(
      writer: axtSchema('axt.DeviceAdd'),
    ).encodeSingleObject({'device': envelope.sender, 'proof': join['proof']});
    await node._transaction(() async {
      final add = await node._signLive(Kind.deviceAdd, null, body);
      await node._saveOwnChain([...await node._ownChain(), add]);
    });
    await _joined(wholeChain: true);
  });

  /// The member's user declines the device of a [JoinRequested]: the app
  /// answers `DEVICE_REJECTED` and closes the connection.
  Future<void> rejectJoin() => _queue = _queue.then((_) async {
    final asked = _asked;
    if (_ended || asked == null) return;
    _asked = null;
    _local.send(await _live!.error(asked, ErrorCode.deviceRejected));
    await _close('the join was declined');
  });

  /// The new device's part: it takes the member's chain, up to the first
  /// message of another kind, or its `DEVICE_REJECTED`
  /// (`spec/keys.md`, section 5.2, step 5).
  Future<void> _whileJoining(Uint8List message) async {
    final Envelope envelope;
    try {
      envelope = decodeMessage(message);
    } on AxtException {
      return;
    }
    switch (envelope.kind) {
      case Kind.deviceAdd || Kind.deviceRemove:
        _joinChain.add(message);
        return;
      case Kind.error:
        final body =
            decodeBody(Kind.error, envelope.body)! as Map<String, Object?>;
        if (body['code'] == ErrorCode.deviceRejected.code) {
          _events.add(const JoinRejected('the member declined the join'));
          await _close('the join was declined');
        }
        return;
      default:
        if (_joinChain.isEmpty) return;
    }
    final node = _node;
    final chain = List.of(_joinChain);
    _joinChain.clear();
    if (!await takesJoinChain(
      chain,
      member: _joinTo!,
      device: node.publicKey,
    )) {
      _events.add(const JoinRejected('the chain does not add this device'));
      await _close('the join failed');
      return;
    }
    await node._transaction(() => node._saveOwnChain(chain));
    _events.add(const Joined());
    await _joined();
    await _process(message);
  }

  /// Tells the app the name of a first contact before its user decides.
  Future<void> _peekManifest(Uint8List message) async {
    try {
      final envelope = decodeMessage(message);
      if (envelope.kind != Kind.manifest ||
          _hex(envelope.sender) != _hex(_peer!)) {
        return;
      }
      final manifest = await checkManifest(envelope.body, envelope.format);
      _showName(manifest['app_name']! as String);
    } on AxtException {
      // A message that is not valid waits for the user like the others.
    }
  }

  Future<void> _process(Uint8List message) async {
    if (_sibling) return _processOfSibling(message);
    final live = _live!;
    final node = _node;
    final hadManifest = live.hasPeerManifest;
    final answers = <Uint8List>[];
    final (received, forwards) = await node._transaction(() async {
      final receiver = await node._receiver();
      live.receiver = receiver;
      _records.sender = receiver.currentSenderOf(_hex(_peer!))?.name ?? '';
      final received = await live.receive(message);
      await node._saveSenders(receiver);
      // Later acknowledgements owed to the app go after its MANIFEST
      // (sync.md, section 22.3).
      if (!hadManifest && live.hasPeerManifest) {
        live.owe(await node._laterAcksFor(_records.sender));
        // So do the replies to proposals kept for this device (shares.md,
        // section 17.1).
        answers.addAll(await node._repliesFor(_hex(_peer!)));
      }
      final forwards = [
        for (final (:id, :receiverVersion) in received.stale)
          ...await node._staleOf(id, receiverVersion),
      ];
      // What the app took from the other app goes on to its siblings
      // (sync.md, sections 17.2 and 20.3).
      final envelope = decodeMessage(message);
      final kind = envelope.kind;
      if (kind == Kind.proposal &&
          live.hasPeerManifest &&
          received.replies.isEmpty &&
          receiver.stateOf(_hex(envelope.sender)) == KeyState.current) {
        final proposal = await node._proposalOfOther(
          message,
          _records.sender,
          _proposals,
        );
        answers.addAll(proposal.replies);
        return (received, [...forwards, ...proposal.forwards]);
      }
      final taken =
          receiver.stateOf(_hex(envelope.sender)) == KeyState.current &&
          switch (kind) {
            Kind.manifest => live.hasPeerManifest,
            Kind.data ||
            Kind.delete ||
            Kind.withdraw => received.outcome != null,
            _ => false,
          };
      if (!taken) return (received, forwards);
      final text = kind == Kind.data ? live.writerText(envelope.body) : null;
      forwards.addAll(await node._takeOfOther(message, text));
      return (received, forwards);
    });
    node._toSiblings(forwards);
    for (final reply in received.replies) {
      _local.send(reply);
    }
    if (!hadManifest && live.hasPeerManifest) {
      _showName(live.peerAppName);
    }
    if (received.waiting case final waiting?) {
      _events.add(OfferWaiting(waiting.offerId, waiting.types));
    }
    if (received.answer case final answer?) {
      _events.add(
        OfferAnswered(answer.offerId, answer.accepted, answer.declined),
      );
    }
    if (received.acks.isNotEmpty) {
      _events.add(RecordsAcknowledged(received.acks));
    }
    if (received.error case final code?) _events.add(ErrorReceived(code));
    // The acknowledgement goes after the commit (protocol.md, section 7.2).
    final (_, acks) = await live.flushAcks();
    for (final ack in acks) {
      _local.send(ack);
    }
    answers.forEach(_local.send);
    if (received.close) await _close('the other app is a removed key');
  }

  /// A message of another device of the app's set (`spec/sync.md`,
  /// sections 7 and 13.1): its own `MANIFEST` goes to the connection as
  /// any app's, and begins the exchange of the set; every message goes to
  /// the set device, in one transaction with what the app gets of it, and
  /// the acknowledgements go after the commit (`spec/protocol.md`, section
  /// 7.2).
  Future<void> _processOfSibling(Uint8List message) async {
    final Envelope envelope;
    try {
      envelope = decodeMessage(message);
    } on AxtException {
      return;
    }
    final node = _node;
    final live = _live!;
    final peer = _hex(_peer!);
    final kind = envelope.kind;
    final own = _hex(envelope.sender) == peer;
    var begins = false;
    if (kind == Kind.manifest) {
      if (own) {
        final had = live.hasPeerManifest;
        final received = await live.receive(message);
        received.replies.forEach(_local.send);
        if (!had && live.hasPeerManifest) _showName(live.peerAppName);
        begins = live.hasPeerManifest && !_siblingOpen;
      }
    } else {
      // Nothing but a MANIFEST before the sibling's valid one (sync.md,
      // 7.1).
      if (!_siblingOpen) return;
      // A message of another kind with another sender than the connection
      // key never gets here: the connection closes on it
      // (`spec/transports.md`, section 4.5).
      if (!own) return;
    }
    if (begins) _siblingOpen = true;
    final sent = await node._transaction(
      () => node._setStep((device, added) async {
        final before = {
          for (final MapEntry(:key, :value) in device.records.entries)
            key: value.state,
        };
        final layers = device.ownerLayers;
        final (outcome, out) = await device.receive(message, peer);
        final sent = [...out];
        if (kind == Kind.forward && outcome == 'APPLIED') {
          await node._takeForwarded(
            message,
            _handlers.onRecord,
            _handlers.currentValue,
          );
        }
        if (begins && !added.contains(peer)) {
          sent.addAll(await device.reconnect(peer));
        }
        // Merged with the sibling: a version to pass gets a stamp above it
        // (sync.md, section 5.3).
        sent.addAll(await device.passVersions());
        await node._tellApp(device, before, _handlers.onRecord);
        await node._tellOwnerChanges(device, layers, _handlers.onRecord);
        if (_proposals case final proposals?) {
          await node._showMerged(device, proposals);
        }
        return sent;
      }),
    );
    node._toSiblings(sent);
    // The acknowledgement goes after the commit (protocol.md, section 7.2).
    node._toSiblings(
      await node._transaction(
        () => node._setStep((device, _) => device.flushAcks()),
      ),
    );
  }

  /// The user accepted the key of a first contact
  /// (`spec/keys.md`, section 3.2): it becomes a known sender, and the
  /// messages kept until now are processed.
  ///
  /// After a code scanned in person the app may accept without asking. A
  /// connection opened by a same-phone text, or to an app's
  /// [AxtNode.listenSamePhone], is trust on first use: the app asks its
  /// user first, with the app name of [ManifestReceived] and the
  /// [PeerConnected.shortFingerprint].
  Future<void> acceptPeer() => _queue = _queue.then((_) async {
    if (_ended || _accepted || _peer == null) return;
    final node = _node;
    await node._transaction(() async {
      final receiver = await node._receiver();
      final key = _hex(_peer!);
      if (receiver.stateOf(key) == KeyState.unknown) {
        receiver.senders.add(KnownSender(key, current: {key}));
      }
      await node._saveSenders(receiver);
      _accepted = true;
      await _chainToSet();
    });
    _sendForwards();
    final held = List.of(_held);
    _held.clear();
    for (final message in held) {
      if (_ended) return;
      await _guarded(() => _process(message));
    }
  });

  /// The user's answer to the offer [offerId] of an [OfferWaiting]: the
  /// app takes the types of [accepted], by their full names, and declines
  /// the others.
  Future<void> answerOffer(String offerId, Set<String> accepted) =>
      _queue = _queue.then((_) async {
        if (_ended) return;
        for (final answer in await _live!.answerOffer(offerId, accepted)) {
          _local.send(answer);
        }
      });

  /// Offers the records of [types] to the other app, each with the number
  /// of records the app would send; the answer comes as [OfferAnswered].
  ///
  /// Throws [StateError] before the other app's `MANIFEST` and before its
  /// key is accepted.
  Future<String> offer(List<({TypeDescription type, int count})> types) {
    final done = Completer<String>();
    _queue = _queue.then((_) async {
      final live = _live;
      if (_ended || !_accepted || live == null || !live.hasPeerManifest) {
        done.completeError(
          StateError('no offer before the manifest and the accepted key'),
        );
        return;
      }
      if (_sibling) {
        done.completeError(
          StateError('no offer to another device of the app\'s set'),
        );
        return;
      }
      final offerId = newRecordId();
      _local.send(
        await live.offer(offerId, [
          for (final t in types) (description: t.type.datum, count: t.count),
        ]),
      );
      done.complete(offerId);
    });
    return done.future;
  }

  /// Sends [records], the app's own records of types the other app
  /// accepted, as in [AxtNode.writeFile]; a record with a null value is
  /// deleted. The acknowledgements come as [RecordsAcknowledged].
  ///
  /// Throws [StateError] for a record of a type without an accepted offer,
  /// and for a deletion without any accepted offer.
  Future<void> send(List<OutgoingRecord> records) {
    final done = Completer<void>();
    _queue = _queue.then((_) async {
      final live = _live;
      if (_ended || live == null) {
        done.completeError(StateError('the connection is not open'));
        return;
      }
      if (_sibling) {
        done.completeError(
          StateError('no records to another device of the app\'s set'),
        );
        return;
      }
      for (final record in records) {
        final type = record.type;
        if (record.value != null && !live.accepted(type!.name) ||
            record.value == null && !live.acceptedAny) {
          done.completeError(
            StateError('${record.id} is of no type with an accepted offer'),
          );
          return;
        }
      }
      final node = _node;
      final to = _hex(_peer!);
      final sharedIds = {
        for (final record in records)
          if (record.value != null) record.id,
      };
      final messages = await node._transaction(() async {
        final messages = <Uint8List>[];
        for (final record in records) {
          final outgoing = await node._outgoing(
            record,
            to: to,
            sharedIds: sharedIds,
            ownUser: false,
            schemas: {},
          );
          if (outgoing == null) continue;
          final (kind, ref, body) = outgoing;
          messages.add(await node._signLive(kind, ref, body));
        }
        return messages;
      });
      messages.forEach(_local.send);
      done.complete();
    });
    return done.future;
  }

  /// Sends the acknowledgements it owes and closes the connection.
  Future<void> close() =>
      _queue = _queue.then((_) => _close('closed by this app'));

  Future<void> _close(String reason) async {
    if (_ended) return;
    final live = _live;
    if (live != null) {
      final (_, acks) = await live.flushAcks();
      acks.forEach(_local.send);
    }
    await _local.close();
    await _end(reason);
  }

  Future<void> _end(String reason) async {
    if (_ended) return;
    _ended = true;
    _manifestTimer?.cancel();
    _node._connections.remove(this);
    _live?.closeConnection();
    _held.clear();
    _events
      ..add(ConnectionEnded(reason))
      ..close();
  }
}

/// The records an [AxtConnection] receives, kept in the node's store as
/// [AxtNode.apply] keeps those of files.
final class _NodeRecords implements LiveRecords {
  _NodeRecords(this._node, this._handlers);

  final AxtNode _node;
  final RecordHandlers _handlers;

  /// The name of the sender of the message in process.
  String sender = '';

  @override
  RecordPolicy get policy => _node._policy;

  @override
  Future<HeldRecord?> held(String id) => _node._heldRecord(sender, id);

  @override
  Future<Map<String, Object?>?> current(String id) =>
      _handlers.currentValue(sender, id);

  @override
  Future<void> keep(
    String id,
    String rawId,
    Applied applied,
    HeldRecord? before,
    Schema? writer,
  ) {
    final type = applied.held.type;
    final reader = type == null ? null : _node._readers[type];
    return _node._keepRecord(
      sender,
      id,
      rawId,
      applied,
      before?.state,
      reader == null ? writer : parseTypeSchema(reader),
      _handlers.onRecord,
    );
  }
}
