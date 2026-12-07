part of 'node.dart';

/// A message of the app's set device for the sibling whose key, as
/// hexadecimal text, is [to].
typedef _ToSibling = ({String to, Uint8List message});

/// The records of the app's own set (`spec/sync.md`): the [SetDevice] of the
/// app, kept in the store under `set`, and what goes between it, the app
/// and the siblings.
extension _SetSync on AxtNode {
  /// The app's set device, loaded from the store or made for its set.
  ///
  /// Its `highest` is one counter with the stamps of the app's own records
  /// outside the set (`stamp`), so that no stamp is given twice
  /// (`spec/sync.md`, section 2.2).
  Future<SetDevice> _set() async {
    final cached = _setDevice;
    if (cached != null) return cached;
    final stored = await _store.read('set');
    final SetDevice device;
    if (stored != null) {
      device = await SetDevice.fromSnapshot(_seed, stored);
    } else {
      final own = await _ownSet();
      final key = _hex(publicKey);
      device = await SetDevice.create(
        _seed,
        [
          for (final k in own.current)
            if (k != key) k,
        ]..sort(),
        removed: own.removed,
        // The devices of one set choose alike (sync.md, section 22.3).
        onDelete: _onDelete(_policy.deleteWithLocalChanges),
        onWithdraw: _onDelete(_policy.withdrawWithLocalChanges),
      );
    }
    final counted = await _store.read('stamp');
    if (counted != null) {
      device.highest = max(device.highest, _decode(counted)! as int);
    }
    device
      ..randomPart = (() => _random.nextInt(32768))
      ..newId = newRecordId;
    for (final type in _readerTypes.values) {
      device.keepDescription(type.datum);
    }
    return _setDevice = device;
  }

  static OnDelete _onDelete(DeleteWithLocalChanges choice) => switch (choice) {
    DeleteWithLocalChanges.delete => OnDelete.delete,
    DeleteWithLocalChanges.keep => OnDelete.keep,
  };

  /// The app's set device if the app has one in its store, or null.
  Future<SetDevice?> _heldSet() async =>
      _setDevice ?? (await _store.read('set') == null ? null : await _set());

  Future<void> _saveSet(SetDevice device) async {
    await _store.write('set', device.snapshot());
    await _store.write('stamp', _encode(device.highest));
  }

  /// Brings the siblings of [device] in line with the app's set: a device
  /// that joined is added (`spec/sync.md`, section 12.3), a removed one is
  /// removed (section 12.2). Gives what the device sends, and the keys it
  /// added.
  Future<(List<Uint8List>, Set<String>)> _reconcile(SetDevice device) async {
    final own = await _ownSet();
    final key = _hex(publicKey);
    final current = {
      for (final k in own.current)
        if (k != key) k,
    };
    for (final sibling in device.siblings.toList()) {
      if (!current.contains(sibling)) device.remove(sibling);
    }
    final added = {
      for (final k in current.toList()..sort())
        if (!device.siblings.contains(k)) k,
    };
    final sent = <Uint8List>[];
    for (final sibling in added) {
      sent.addAll(await device.add(sibling));
    }
    return (sent, added);
  }

  /// One step of the set device, in the transaction that runs it: [step]
  /// gets the device, set to the clock, and the keys of the siblings just
  /// added. The device is saved after it; gives what it sends.
  Future<List<_ToSibling>> _setStep(
    Future<List<Uint8List>> Function(SetDevice device, Set<String> added) step,
  ) async {
    final device = await _set();
    final now = _clock().millisecondsSinceEpoch;
    device.at(now, const []);
    final (sent, added) = await _reconcile(device);
    // The days that passed since the last step: resends, the holding
    // window and what the device forgets (sync.md, sections 10.1, 10.3 and
    // 11.3).
    final today = now ~/ Duration.millisecondsPerDay;
    final stored = await _store.read('setday');
    final last = stored == null ? today : _decode(stored)! as int;
    if (today > last) sent.addAll(await device.days(today - last));
    if (stored == null || today > last) {
      await _store.write('setday', _encode(today));
    }
    sent.addAll(await step(device, added));
    await _oweLaterAcks(device.takeAppAcks());
    final out = [
      for (final m in sent) (to: _addresseeOf(m), message: m),
      for (final (to, m) in device.takePassed()) (to: to, message: m),
    ];
    await _saveSet(device);
    return out;
  }

  /// A message that another app sent this device itself, in a live
  /// connection or, with [file], in a file (`spec/sync.md`, sections 17.2
  /// and 20): the set device keeps it and forwards it to the siblings;
  /// [text] is the writer schema of a `DATA`. The app answers the other app
  /// itself; the set device answers nothing. Runs in the caller's
  /// transaction.
  Future<List<_ToSibling>> _takeOfOther(
    Uint8List message,
    String? text, {
    bool file = false,
  }) => _setStep((device, _) async {
    device.meet(_hex(decodeMessage(message).sender));
    final did = await device.take(message, text, file: file);
    device.dropAppAcks();
    return did.sent;
  });

  /// The message of another app inside a `FORWARD` that the set device
  /// processed, as if the app had received it from that app, with nothing
  /// to it (`spec/sync.md`, sections 19.1 and 19.2): a chain message goes
  /// to the known senders, a record message is kept as the app keeps a
  /// received one and handed to [onRecord]; a key it makes known is a known
  /// sender without the user. Runs in the caller's transaction.
  Future<void> _takeForwarded(
    Uint8List forward,
    Future<void> Function(RecordChange change) onRecord,
    Future<Map<String, Object?>?> Function(String sender, String id)
    currentValue,
  ) async {
    final outer = decodeMessage(forward);
    final body = decodeBody(Kind.forward, outer.body)! as Map<String, Object?>;
    final inner = body['message']! as Uint8List;
    final text = body['schema'] as String?;
    final envelope = decodeMessage(inner);
    final signer = _hex(envelope.sender);
    final receiver = await _receiver();
    if (receiver.stateOf(signer) == KeyState.unknown) {
      receiver.senders.add(KnownSender(signer, current: {signer}));
    }
    final kind = envelope.kind;
    if (kind == Kind.deviceAdd || kind == Kind.deviceRemove) {
      await receiver.receiveChain([inner]);
    }
    await _saveSenders(receiver);
    final ref = envelope.record;
    final recordKind = switch (kind) {
      Kind.data => RecordKind.data,
      Kind.delete => RecordKind.delete,
      Kind.withdraw => RecordKind.withdraw,
      _ => null,
    };
    if (recordKind == null || ref == null) return;
    final sender = receiver.currentSenderOf(signer)?.name;
    if (sender == null) return;
    final id = recordKey(ref.id);
    final held = await _heldRecord(sender, id);
    Schema? writer;
    String? type;
    Map<String, Object?>? value;
    if (text != null) {
      writer = parseTypeSchema(text);
      type = sync.recordName(writer);
      if (held == null || ref.version > held.version) {
        final reader = _readers[type];
        value =
            decodeRecord(
                  writer,
                  reader == null ? null : parseTypeSchema(reader),
                  envelope.body,
                )!
                as Map<String, Object?>;
      }
    }
    // Only a message that the answering device took is forwarded, so its
    // type and version pass here too.
    final applied = applyRecordMessage(
      held: held,
      current: held?.state == HeldState.there
          ? await currentValue(sender, ref.id)
          : null,
      kind: recordKind,
      version: ref.version,
      policy: _policy,
      type: type,
      value: value,
    );
    final reader = type == null ? null : _readers[type];
    await _keepRecord(
      sender,
      id,
      ref.id,
      applied,
      held?.state,
      reader == null ? writer : parseTypeSchema(reader),
      onRecord,
    );
  }

  /// A `STALE` of another app for the app's record [id], with that app's
  /// [receiverVersion] (`spec/sync.md`, section 5.3): a record of the set
  /// goes on under a version above it. Runs in the caller's transaction.
  Future<List<_ToSibling>> _staleOf(String id, int receiverVersion) async {
    if (await _heldSet() == null) return const [];
    return _setStep((device, _) async {
      device.staleOf(id, receiverVersion);
      return const [];
    });
  }

  /// A change of the app's user to the received record [id] of [sender]
  /// (`spec/sync.md`, section 21.2): [action] on the set device with the
  /// field values [values] gives; one step in one transaction.
  Future<void> _ownerStep(
    String sender,
    String id,
    String action,
    Map<String, Uint8List> Function(SenderLayer layer, sync.SyncState? owner)
    values,
  ) async {
    await _checkNotRemoved();
    final sent = await _transaction(
      () => _setStep((device, _) async {
        final layer = device.senderLayer(sender, id);
        if (layer == null) {
          throw ArgumentError.value(id, 'id', 'no record of $sender');
        }
        final given = values(layer, device.ownerLayers[(sender, id)]);
        if ((action == 'set' || action == 'discard') && given.isEmpty) {
          return const [];
        }
        return (await device.layerChange(sender, id, action, given)).$2;
      }),
    );
    _toSiblings(sent);
  }

  /// Keeps the later acknowledgements the set device owes other apps
  /// (`spec/sync.md`, section 22.3) for the next live connection with each.
  /// Only the device that answered a message `KEPT` owes them. Runs in the
  /// caller's transaction.
  Future<void> _oweLaterAcks(
    Map<String, List<Map<String, Object?>>> acks,
  ) async {
    if (acks.isEmpty) return;
    final receiver = await _receiver();
    for (final MapEntry(key: signer, value: entries) in acks.entries) {
      final sender = receiver.currentSenderOf(signer)?.name;
      if (sender == null) continue;
      final key = 'laterack/$sender';
      final stored = await _store.read(key);
      await _store.write(
        key,
        _encode([
          ...?(stored == null ? null : _decode(stored)! as List<Object?>),
          for (final e in entries)
            {'id': e['id'], 'version': e['version'], 'outcome': e['outcome']},
        ]),
      );
    }
  }

  /// The later acknowledgements owed to the app [sender], taken from the
  /// store: those for a record of which a later message came in between
  /// are dropped. Runs in the caller's transaction.
  Future<List<AckEntry>> _laterAcksFor(String sender) async {
    final key = 'laterack/$sender';
    final stored = await _store.read(key);
    if (stored == null) return const [];
    await _store.delete(key);
    return [
      for (final e
          in (_decode(stored)! as List<Object?>).cast<Map<String, Object?>>())
        if ((await _heldRecord(
              sender,
              recordKey(e['id']! as String),
            ))?.version ==
            e['version'])
          (
            id: e['id']! as String,
            version: e['version']! as int,
            outcome: Outcome.values.firstWhere((o) => o.code == e['outcome']),
            receiverVersion: e['version']! as int,
            keptFields: const [],
          ),
    ];
  }

  /// The key in the `to` of the body of [message], as hexadecimal text.
  static String _addresseeOf(Uint8List message) {
    final envelope = decodeMessage(message);
    final body =
        decodeBody(envelope.kind, envelope.body)! as Map<String, Object?>;
    return _hex(body['to']! as Uint8List);
  }

  /// Sends [messages] in the open connections to their siblings whose
  /// exchange has begun; one for a sibling without such a connection is
  /// dropped, and the device sends what is due again when the next
  /// connection begins (`spec/sync.md`, sections 10.3 and 13.1).
  void _toSiblings(List<_ToSibling> messages) {
    for (final (:to, :message) in messages) {
      final connection = _connections
          .where(
            (c) => c._siblingOpen && c._peer != null && _hex(c._peer!) == to,
          )
          .lastOrNull;
      connection?._local.send(message);
    }
  }

  /// A change of the app's user to the record [id], as [body] makes it on
  /// the set device and its record, or null; one step in one transaction.
  Future<void> _userStep(
    String id,
    Future<(bool, List<Uint8List>)?> Function(SetDevice device, SetRecord? held)
    body,
  ) async {
    await _checkNotRemoved();
    final key = uuidKey(id);
    if (key == null) throw ArgumentError.value(id, 'id', 'not a UUID');
    final sent = await _transaction(
      () => _setStep((device, _) async {
        final done = await body(device, device.records[key]);
        if (done == null) return const [];
        if (!done.$1) {
          throw StateError('no stamp is left for a change (sync.md, 2.3)');
        }
        return done.$2;
      }),
    );
    _toSiblings(sent);
  }

  /// The app's type [name]: one of its readers, or else the latest version
  /// of it that the set device holds a description of; null for none.
  TypeDescription? _typeNamed(SetDevice device, String name) {
    for (final type in _readerTypes.values) {
      if (type.name == name) return type;
    }
    TypeDescription? latest;
    for (final description in device.descriptions) {
      final type = TypeDescription.of(description);
      if (type.name == name &&
          (latest == null ||
              sync.axtVersionOf(type.schema) >
                  sync.axtVersionOf(latest.schema))) {
        latest = type;
      }
    }
    return latest;
  }

  /// The schema the set device holds with the fingerprint [fp], or null.
  static Schema? _schemaOf(SetDevice device, Uint8List fp) {
    final text = device.schemaText(_hex(fp));
    return text == null ? null : parseTypeSchema(text);
  }

  /// The value of the record [held] in [state], read with the app's type
  /// of it, or else with the schema of one of its field states; null for a
  /// deleted record (`spec/sync.md`, sections 4.3 and 25.4).
  Map<String, Object?>? _valueOf(
    SetDevice device,
    SetRecord held,
    sync.SyncState state,
  ) {
    if (state.deleted) return null;
    var reader = _typeNamed(device, held.type)?.schema;
    if (reader == null) {
      for (final f in state.fields.values) {
        if (_schemaOf(device, f.schema) case final RecordSchema schema) {
          reader = schema;
          break;
        }
      }
    }
    if (reader == null) return const {};
    return sync.composeRecord(state, reader, (fp) => _schemaOf(device, fp));
  }

  /// Hands the app every received record whose owner's layer a sibling
  /// changed since [before], the states of the layers then, as the set
  /// device shows it (`spec/sync.md`, sections 21 and 22.1).
  Future<void> _tellOwnerChanges(
    SetDevice device,
    Map<(String, String), sync.SyncState> before,
    Future<void> Function(RecordChange change) onRecord,
  ) async {
    for (final MapEntry(key: (signer, id), :value)
        in device.ownerLayers.entries) {
      if (identical(before[(signer, id)], value)) continue;
      final layer = device.senderLayer(signer, id)!;
      final shown = device.shownOf(device.senderInfo(signer)!.sender, id);
      Map<String, Object?>? composed;
      if (shown.record == sync.Shown.there || shown.record == sync.Shown.kept) {
        final text = layer.schema ?? layer.beside!.schema!;
        final writer = parseTypeSchema(text) as RecordSchema;
        final reader = _typeNamed(device, sync.recordName(writer)!)?.schema;
        composed = sync.composeRecord(
          sync.SyncState({
            for (final MapEntry(key: name, value: v) in shown.fields.entries)
              name: sync.FieldState(v.value, v.schema, 1, Uint8List(32)),
          }),
          reader ?? writer,
          (fp) =>
              _hex(fp) == fingerprintOf(text) ? writer : _schemaOf(device, fp),
        );
      }
      await onRecord(
        RecordChange(
          sender: signer,
          id: id,
          type: layer.type ?? layer.beside?.type,
          value: composed,
          outcome: Outcome.applied,
          kind: composed == null
              ? RecordChangeKind.deleted
              : RecordChangeKind.changed,
        ),
      );
    }
  }

  /// Hands the app every record of [device] whose value or presence changed
  /// since [before], the states of its records then.
  Future<void> _tellApp(
    SetDevice device,
    Map<String, sync.SyncState> before,
    Future<void> Function(RecordChange change) onRecord,
  ) async {
    for (final MapEntry(:key, value: held) in device.records.entries) {
      final old = before[key];
      if (identical(old, held.state)) continue;
      final value = _valueOf(device, held, held.state);
      final RecordChangeKind kind;
      if (old == null) {
        kind = value == null
            ? RecordChangeKind.deleted
            : RecordChangeKind.changed;
      } else if (old.deleted) {
        if (value == null) continue;
        kind = RecordChangeKind.undeleted;
      } else if (value == null) {
        kind = RecordChangeKind.deleted;
      } else {
        if (sameValue(_valueOf(device, held, old), value)) continue;
        kind = RecordChangeKind.changed;
      }
      await onRecord(
        RecordChange(
          sender: _hex(publicKey),
          id: device.idOf(key) ?? key,
          type: held.type,
          value: value,
          outcome: Outcome.applied,
          kind: kind,
        ),
      );
    }
  }
}
