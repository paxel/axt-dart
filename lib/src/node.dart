/// The public face of the library: one installation of an app that speaks
/// AXT through files and live connections on the local network, keeping its
/// AXT state in the app's store (`docs/adr/0001-the-public-api.md`).
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:crypto/crypto.dart' as crypto;

import 'container.dart';
import 'device_sets.dart';
import 'discovery.dart';
import 'ed25519.dart' as ed25519;
import 'envelope.dart';
import 'errors.dart';
import 'file_reader.dart';
import 'limits.dart';
import 'links.dart' show withoutLinks;
import 'live_session.dart';
import 'local_connection.dart';
import 'manifest.dart';
import 'proposals.dart'
    show
        OpenProposal,
        OwnRecord,
        ProposalAnswer,
        ProposalOwner,
        ProposalReceiver;
import 'qr.dart';
import 'record_decoder.dart' show decodeRecord, parseTypeSchema;
import 'records.dart';
import 'relation_index.dart';
import 'siblings.dart'
    show OnDelete, SenderLayer, SetDevice, SetRecord, fingerprintOf, uuidKey;
import 'signing.dart';
import 'sync.dart' as sync;
import 'type_description.dart';

part 'connection.dart';
part 'own_set.dart';
part 'owner_proposals.dart';
part 'set_sync.dart';

/// The key-value storage of bytes that the app implements for the library.
///
/// The library runs every received file, every written file and every
/// message of a live connection in one [transaction], one at a time; the
/// app runs it on the same connection as its own data, so that both are
/// written together or not at all.
abstract interface class AxtStore {
  /// The value of [key], or null.
  Future<Uint8List?> read(String key);

  /// Sets [key] to [value].
  Future<void> write(String key, Uint8List value);

  /// Removes [key].
  Future<void> delete(String key);

  /// The keys that begin with [prefix], in any order.
  Future<List<String>> list(String prefix);

  /// Runs [body] as one transaction.
  Future<T> transaction<T>(Future<T> Function() body);
}

/// What happened to a received record, as the app sees it.
enum RecordChangeKind {
  /// The record is new, or its value changed.
  changed,

  /// The record was deleted; the change has no value.
  deleted,

  /// The record was deleted or withdrawn, and is there again.
  undeleted,

  /// The sender withdrew the record; the change has no value.
  withdrawn,
}

/// What the app gets for one received record that changed what it holds.
final class RecordChange {
  const RecordChange({
    required this.sender,
    required this.id,
    required this.type,
    required this.value,
    required this.outcome,
    required this.kind,
  });

  /// The sender, by the key it was first accepted with.
  final String sender;

  /// The record's id, as its sender wrote it.
  final String id;

  /// The record's type, or null for a tombstone of a record never seen.
  final String? type;

  /// The record as the app now holds it, merged with its user's changes;
  /// null when the record is deleted or withdrawn.
  final Map<String, Object?>? value;

  /// `APPLIED`, `MERGED` or `WITHDRAWN`.
  final Outcome outcome;

  /// What happened to the record.
  final RecordChangeKind kind;
}

/// A record of the app's own, as it hands it to the library to send.
final class OutgoingRecord {
  /// A record that is there, with its type and its value; [withLinks] when a
  /// share for the receiver that names it lets its links go along
  /// (`spec/shares.md`, section 19.1).
  const OutgoingRecord(
    this.id,
    this.type,
    Map<String, Object?> this.value, {
    this.withLinks = false,
  });

  /// A record its user deleted.
  const OutgoingRecord.deleted(this.id)
    : type = null,
      value = null,
      withLinks = false;

  /// The record's id, a UUID the app keeps beside its entity.
  final String id;

  /// The record's type, whose derived schema is the writer schema; null for
  /// a deleted record.
  final TypeDescription? type;

  /// The value; null for a deleted record.
  final Map<String, Object?>? value;

  /// Whether its links go along: its relations to records not shared in the
  /// same file and to things outside AXT, and its extensions.
  final bool withLinks;
}

/// What [AxtNode.inspect] found in a file, before anything is applied.
final class FilePreview {
  const FilePreview._({
    required this.file,
    required this.sender,
    required this.shortFingerprint,
    required this.appName,
    required this.firstContact,
    required this.senderRemoved,
    required this.fitting,
  });

  final CheckedFile file;

  /// The key in `axt.sender`, as hexadecimal text.
  final String sender;

  /// Its short fingerprint, for the user to compare.
  final String shortFingerprint;

  /// The app name of a valid `MANIFEST` in the file, or null.
  final String? appName;

  /// Whether the sender is no known sender, even after the chain.
  final bool firstContact;

  /// Whether the sender is a removed key, so that nothing is applied.
  final bool senderRemoved;

  /// The record messages by type that fit the app's manifest.
  final Map<String, int> fitting;
}

/// What [AxtNode.apply] did with a file.
final class FileResult {
  const FileResult(this.accepted, this.records, {this.removedFromSet = false});

  /// Whether the file removed the app's own key from its set: the app is
  /// in the removed state of [AxtNode.isRemoved] now.
  final bool removedFromSet;

  /// Whether the sender was known or accepted, so that records were applied.
  final bool accepted;

  /// One entry for each record message of the file, in its order.
  final List<FileRecordResult> records;
}

/// A record of a sender, or of the app itself, by the sender's name as
/// [RecordChange.sender] gives it, or the app's own key as hexadecimal text,
/// and the record's id.
final class RecordAddress {
  const RecordAddress(this.sender, this.id);

  final String sender;

  /// The id, in lower case.
  final String id;

  @override
  bool operator ==(Object other) =>
      other is RecordAddress && other.sender == sender && other.id == id;

  @override
  int get hashCode => Object.hash(sender, id);

  @override
  String toString() => '$sender/$id';
}

/// A relation that points at a record: the record that holds it, and the
/// relation's id.
typedef Link = ({RecordAddress holder, String relation});

final Random _random = Random.secure();

/// A new record id: a UUID of version 7 (RFC 9562).
String newRecordId({DateTime? now}) {
  final ms = (now ?? DateTime.now()).millisecondsSinceEpoch;
  final bytes = Uint8List(16);
  for (var i = 0; i < 6; i++) {
    bytes[i] = (ms >> (8 * (5 - i))) & 0xff;
  }
  for (var i = 6; i < 16; i++) {
    bytes[i] = _random.nextInt(256);
  }
  bytes[6] = 0x70 | (bytes[6] & 0x0f);
  bytes[8] = 0x80 | (bytes[8] & 0x3f);
  final hex = [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')]
      .join();
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
      '${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
}

/// The next state stamp after [highest] (`spec/sync.md`, section 2.2).
int nextStamp(int highest, {required int nowMs, required int random}) {
  final clock = BigInt.from(nowMs) * BigInt.from(65536);
  final base = clock > BigInt.from(highest) + BigInt.one
      ? clock
      : BigInt.from(highest) + BigInt.one;
  final next = base + BigInt.from(random);
  if (base + BigInt.from(32767) > BigInt.parse('9223372036854775807')) {
    throw StateError('no stamp is left');
  }
  return next.toInt();
}

String _hex(List<int> bytes) =>
    [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')].join();

Uint8List _unhex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

/// A generic value as JSON, bytes tagged so that they come back as bytes.
Object? _toJson(Object? value) => switch (value) {
  Uint8List() => {r'$bytes': _hex(value)},
  Map<String, Object?>() => {
    for (final e in value.entries) e.key: _toJson(e.value),
  },
  List<Object?>() => [for (final v in value) _toJson(v)],
  _ => value,
};

Object? _fromJson(Object? value) => switch (value) {
  {r'$bytes': final String hex} => _unhex(hex),
  Map<String, Object?>() => {
    for (final e in value.entries) e.key: _fromJson(e.value),
  },
  List<Object?>() => [for (final v in value) _fromJson(v)],
  _ => value,
};

Uint8List _encode(Object? json) => utf8.encode(jsonEncode(_toJson(json)));

Object? _decode(Uint8List bytes) => _fromJson(jsonDecode(utf8.decode(bytes)));

/// A transaction of the store while it runs.
final class _Running {
  bool open = true;
}

/// One installation of an app that speaks AXT.
final class AxtNode {
  AxtNode._(
    this._store,
    this._seed,
    this.publicKey,
    this._manifest,
    this._readers,
    this._readerTypes,
    this._policy,
    this._clock,
  );

  /// Opens the library on the app's [store], with the seed of the app's
  /// Ed25519 signing key, its own [manifest] content (without `revision`),
  /// the [readers], its own types by which it reads the records of others,
  /// and its [policy] for its user's changes.
  ///
  /// The library raises the manifest's revision whenever its content changes.
  static Future<AxtNode> open({
    required AxtStore store,
    required Uint8List signingSeed,
    required Map<String, Object?> manifest,
    List<TypeDescription> readers = const [],
    RecordPolicy policy = const RecordPolicy(),
    DateTime Function()? clock,
  }) async {
    final publicKey = await ed25519.publicKeyOf(signingSeed);
    return AxtNode._(
      store,
      Uint8List.fromList(signingSeed),
      publicKey,
      manifest,
      {for (final type in readers) type.name: type.schemaText},
      {for (final type in readers) type.fingerprint: type},
      policy,
      clock ?? DateTime.now,
    );
  }

  final AxtStore _store;
  final Uint8List _seed;

  /// The app's own Ed25519 public key.
  final Uint8List publicKey;

  final Map<String, Object?> _manifest;
  final Map<String, String> _readers;

  /// The [_readers] by the fingerprints of their schemas.
  final Map<int, TypeDescription> _readerTypes;
  final RecordPolicy _policy;
  final DateTime Function() _clock;

  /// The open connections and listeners, which end when the app's own key
  /// is removed from its set.
  final Set<AxtConnection> _connections = {};
  final Set<AxtListener> _listeners = {};

  /// The app's own key was removed from its set: every connection and
  /// listener ends, since the app signs nothing more.
  void _endForRemoval() {
    for (final connection in List.of(_connections)) {
      connection._removed();
    }
    for (final listener in List.of(_listeners)) {
      unawaited(listener.close());
    }
  }

  /// The last transaction in line; the library's transactions run one
  /// after the other, also for several connections at once.
  Future<void> _lastTransaction = Future.value();

  /// The app's set device as the store holds it, while it is loaded; it is
  /// dropped when a transaction fails, so that it is never ahead of the
  /// store.
  SetDevice? _setDevice;

  static final Object _inTransaction = Object();

  /// Runs [body] in a transaction of the store, after the transactions
  /// before it; within one that is still running, [body] joins it. Code
  /// that a transaction started and that runs after its end, such as a
  /// timer, gets a transaction of its own.
  Future<T> _transaction<T>(Future<T> Function() body) {
    final running = Zone.current[_inTransaction];
    if (running is _Running && running.open) return body();
    final result = _lastTransaction.then((_) {
      final token = _Running();
      return runZoned(
            () => _store.transaction(body),
            zoneValues: {_inTransaction: token},
          )
          .whenComplete(() => token.open = false)
          .then(
            (value) => value,
            onError: (Object e, StackTrace s) {
              _setDevice = null;
              Error.throwWithStackTrace(e, s);
            },
          );
    });
    _lastTransaction = result.then((_) {}, onError: (_) {});
    return result;
  }

  /// The short fingerprint of the app's own key, for its settings.
  String get shortFingerprintOfOwnKey => shortFingerprint(publicKey);

  Future<DeviceSetReceiver> _receiver() async {
    final senders = <KnownSender>[];
    for (final key in await _store.list('sender/')) {
      final json = _decode((await _store.read(key))!)! as Map<String, Object?>;
      senders.add(
        KnownSender(
          json['name']! as String,
          current: {...(json['current']! as List<Object?>).cast<String>()},
          removed: {...(json['removed']! as List<Object?>).cast<String>()},
        ),
      );
    }
    final receiver = DeviceSetReceiver(senders: senders);
    final joined = await _store.read('joined');
    if (joined != null) {
      receiver.joinedInto.addAll(
        (_decode(joined)! as Map<String, Object?>).cast<String, String>(),
      );
    }
    return receiver;
  }

  Future<void> _saveSenders(DeviceSetReceiver receiver) async {
    await _store.write('joined', _encode(receiver.joinedInto));
    for (final key in await _store.list('sender/')) {
      await _store.delete(key);
    }
    for (final sender in receiver.senders) {
      await _store.write(
        'sender/${sender.name}',
        _encode({
          'name': sender.name,
          'current': sender.current.toList(),
          'removed': sender.removed.toList(),
        }),
      );
    }
  }

  Map<String, Object?> get _manifestValue => {'revision': 1, ..._manifest};

  /// The app's manifest with its revision, raised when the content changed
  /// since the revision it last sent (manifest.md, section 3.8).
  Future<Map<String, Object?>> _revisedManifest() async {
    final digest = _hex(crypto.sha256.convert(_encode(_manifest)).bytes);
    final stored = await _store.read('manifest');
    final json = stored == null
        ? null
        : _decode(stored)! as Map<String, Object?>;
    var revision = (json?['revision'] as int?) ?? 1;
    if (json != null && json['digest'] != digest) revision++;
    await _store.write(
      'manifest',
      _encode({'revision': revision, 'digest': digest}),
    );
    return {..._manifest, 'revision': revision};
  }

  /// Whether another device of the app's set removed the app's own key
  /// (`spec/keys.md`, section 5.3). The app then signs nothing more: every
  /// call that would sign throws [AxtException] `DEVICE_REJECTED`, so it
  /// neither listens nor connects nor writes files. Its state stays; to
  /// come back, the app opens the library with a new signing key and joins
  /// again.
  Future<bool> isRemoved() async => await _store.read('removed') != null;

  /// Its user created the record [id], a UUID, of [type] with [value]: one
  /// change of `spec/sync.md`, section 3.5, which stamps every field, and
  /// which the library sends to the other devices of the app's set.
  ///
  /// [create], [change], [delete] and [undelete] each run in one
  /// transaction of the store. Throws [StateError] for a record the app's
  /// set holds already, and when no stamp is left (section 2.3); and
  /// [AxtException] `DEVICE_REJECTED` once the app's own key is removed from
  /// its set.
  Future<void> create(
    String id,
    TypeDescription type,
    Map<String, Object?> value,
  ) => _userStep(id, (device, held) async {
    if (held != null) throw StateError('the record $id exists');
    device.keepDescription(type.datum);
    final schema = type.schema;
    return device.userChange(
      id,
      type.name,
      sync.ChangeAction.create,
      sync.recordParts(schema, sync.fieldBytes(schema, type.encode(value))),
      crc64ToBytes(type.fingerprint),
    );
  });

  /// Its user changed the record [id] to [value], in one step: the library
  /// stamps only the fields whose value differs from the one it holds, with
  /// one stamp (`spec/sync.md`, section 3.5); a value that changes no field
  /// takes no stamp. The value is of the app's type of the record, one of
  /// its readers or the type it was created with.
  ///
  /// Throws [StateError] for a record that is not there.
  Future<void> change(String id, Map<String, Object?> value) =>
      _userStep(id, (device, held) async {
        if (held == null || held.state.deleted) {
          throw StateError('the record $id is not there');
        }
        final type =
            _typeNamed(device, held.type) ??
            (throw StateError('the app has no type ${held.type}'));
        final schema = type.schema;
        final fields = held.state.fields;
        final parts = <String, Uint8List>{};
        for (final MapEntry(key: name, value: bytes)
            in sync.fieldBytes(schema, type.encode(value)).entries) {
          if (sync.elementMember(schema, name) == null) {
            parts[name] = bytes;
          } else {
            parts.addAll(sync.listChange(schema, name, bytes, fields));
          }
        }
        final changed = {
          for (final MapEntry(:key, :value) in parts.entries)
            if (!sync.sameBytes(fields[key]?.value, value)) key: value,
        };
        if (changed.isEmpty) return null;
        return device.userChange(
          id,
          held.type,
          sync.ChangeAction.set,
          changed,
          crc64ToBytes(type.fingerprint),
        );
      });

  /// Its user deleted the record [id] (`spec/sync.md`, section 3.5).
  ///
  /// Throws [StateError] for a record that is not there.
  Future<void> delete(String id) => _userStep(id, (device, held) async {
    if (held == null || held.state.deleted) {
      throw StateError('the record $id is not there');
    }
    return device.userChange(
      id,
      held.type,
      sync.ChangeAction.delete,
      const {},
      Uint8List(8),
    );
  });

  /// Its user took back the deletion of the record [id] (`spec/sync.md`,
  /// section 3.5).
  ///
  /// Throws [StateError] for a record that is not deleted.
  Future<void> undelete(String id) => _userStep(id, (device, held) async {
    if (held == null || !held.state.deleted) {
      throw StateError('the record $id is not deleted');
    }
    return device.userChange(
      id,
      held.type,
      sync.ChangeAction.takeBack,
      const {},
      Uint8List(8),
    );
  });

  /// Reports that the app's user changed the received record [id] of
  /// [sender] to [value]: the fields that differ from what the sender sent
  /// go to the other devices of the set as the owner's values
  /// (`spec/sync.md`, section 21).
  ///
  /// Throws [ArgumentError] for a record the app does not hold of
  /// [sender], and [AxtException] `DEVICE_REJECTED` on a removed device.
  Future<void> changeReceived(
    String sender,
    String id,
    Map<String, Object?> value,
  ) => _ownerStep(sender, id, 'set', (layer, owner) {
    final writer = parseTypeSchema(layer.schema!);
    final changed = <String, Uint8List>{};
    for (final MapEntry(key: name, value: bytes) in layer.values.entries) {
      if (!value.containsKey(name)) continue;
      final given = AvroCodec(writer: sync.fieldNamed(writer, name)!.schema)
          .encode(value[name]);
      if (sync.elementMember(writer, name) == null) {
        if (!sync.sameBytes(given, bytes)) changed[name] = given;
        continue;
      }
      // A list merged per element goes as the parts that differ from the
      // sender's (sync.md, section 25.6).
      final theirs = sync.splitValue(writer, name, bytes);
      final parts = sync.listChange(writer, name, given, {
        for (final MapEntry(key: part, value: v) in theirs.entries)
          part: sync.FieldState(v, Uint8List(8), 0, Uint8List(32)),
        ...?owner?.fields,
      });
      for (final MapEntry(key: part, value: v) in parts.entries) {
        if (!sync.sameBytes(theirs[part], v)) changed[part] = v;
      }
    }
    return changed;
  });

  /// Reports that the app's user deleted the received record [id] of
  /// [sender]; the other devices of the set take the deletion
  /// (`spec/sync.md`, section 21).
  ///
  /// Throws as [changeReceived].
  Future<void> deleteReceived(String sender, String id) =>
      _ownerStep(sender, id, 'delete', (_, _) => const {});

  /// Reports that the app's user went back to what [sender] sent for the
  /// [fields] of the received record [id], which the user had changed
  /// (`spec/sync.md`, section 21.2); a field the user did not change is
  /// passed over.
  ///
  /// Throws as [changeReceived].
  Future<void> discardReceived(String sender, String id, List<String> fields) =>
      _ownerStep(
        sender,
        id,
        'discard',
        (_, owner) => {
          for (final name in fields)
            if (owner?.fields[name]?.value != null) name: Uint8List(0),
        },
      );

  /// Reports that the app's user took back their deletion of the received
  /// record [id] of [sender] (`spec/sync.md`, section 21.2).
  ///
  /// Throws as [changeReceived].
  Future<void> undeleteReceived(String sender, String id) =>
      _ownerStep(sender, id, 'take_back', (_, _) => const {});

  /// Reports that the app's user keeps the received record [id] of
  /// [sender] although its sender deleted or withdrew it (`spec/sync.md`,
  /// section 21.2); nothing happens where the record is not deleted by its
  /// sender or holds no change of the user.
  ///
  /// Throws as [changeReceived].
  Future<void> keepReceived(String sender, String id) =>
      _ownerStep(sender, id, 'keep', (_, _) => const {});

  /// Reports that the app's user gives up keeping the received record [id]
  /// of [sender], and takes its sender's deletion after all (`spec/sync.md`,
  /// section 21.2); nothing happens without a keep.
  ///
  /// Throws as [changeReceived].
  Future<void> giveUpReceived(String sender, String id) =>
      _ownerStep(sender, id, 'give_up', (_, _) => const {});

  /// The open proposals of other apps for the app's records, to show its
  /// user (`spec/shares.md`, section 15.1). [handlers] tell which records
  /// the app still shares and which proposals it answered: a proposal for a
  /// record no longer shared with its proposer, or deleted, is dropped
  /// without a reply (section 15.4).
  Future<List<Proposal>> proposals(ProposalHandlers handlers) => _transaction(
    () async => [for (final (_, p) in await _openProposals(handlers)) p],
  );

  /// The user answers the open proposal [proposalId] of [sender]
  /// (`spec/shares.md`, sections 15.1 and 15.2): [accepted] when the user
  /// takes it whole. The reply goes to the proposing device now, or in the
  /// next live connection with it. The app keeps the answer in its records,
  /// as [ProposalHandlers.answerOf] gives it back.
  ///
  /// Gives the record's new value when [accepted], to keep as the app's
  /// record; null otherwise.
  ///
  /// Throws [StateError] when the proposal is not open, and, when
  /// [accepted], when a proposed value cannot be shown on this device or no
  /// stamp can be taken.
  Future<Map<String, Object?>?> answerProposal(
    String sender,
    String proposalId, {
    required bool accepted,
    required ProposalHandlers handlers,
  }) async {
    final (sent, value) = await _transaction(() async {
      final open = await _openProposals(handlers);
      final match = open
          .where((e) => e.$2.sender == sender && e.$2.proposalId == proposalId)
          .firstOrNull;
      if (match == null) {
        throw StateError('no open proposal $proposalId of $sender');
      }
      final (signer, proposal) = match;
      if (accepted && proposal.fields.any((f) => !f.shown)) {
        throw StateError('a proposed value cannot be shown on this device');
      }
      var made = false;
      Map<String, Object?>? value;
      final sent = await _setStep((device, _) async {
        final (ok, out) = await device.answerProposal(
          signer,
          proposalId,
          accepted ? 'ACCEPTED' : 'DECLINED',
        );
        made = ok;
        if (ok && accepted) {
          final held = device.records[uuidKey(proposal.id)]!;
          value = _valueOf(device, held, held.state);
        }
        return out;
      });
      if (!made) throw StateError('no stamp can be taken');
      final toSiblings = <_ToSibling>[];
      for (final m in sent) {
        if (decodeMessage(m.message).kind == Kind.proposalReply) {
          await _sendReply(m.to, m.message);
        } else {
          toSiblings.add(m);
        }
      }
      return (toSiblings, value);
    });
    _toSiblings(sent);
    return value;
  }

  /// Listens on the local network on [address] (all IPv4 addresses when
  /// null) and [port] (0: one of the system's choice), with a certificate
  /// made for this time of listening. With [discovery] and [instance], it
  /// advertises itself under [instance] until [AxtListener.close].
  ///
  /// The records of every connection go through [handlers], as in [apply].
  ///
  /// With [join], the listener's code is a join code, by which a new device
  /// of the app's user joins the app's set: a connection to it brings
  /// [JoinRequested] for one new device (`spec/transports.md`, section 4.7).
  ///
  /// The code never holds a loopback address, which would make it a
  /// same-phone text (`spec/transports.md`, section 3.4): without a network
  /// address it has no `local`, and serves only to compare the key in
  /// person; a join code then has no text. Two apps on the same phone use
  /// [listenSamePhone].
  ///
  /// Throws [ArgumentError] for a loopback [address].
  Future<AxtListener> listen({
    required RecordHandlers handlers,
    ProposalHandlers? proposals,
    InternetAddress? address,
    int port = 0,
    AxtDiscovery? discovery,
    String? instance,
    bool join = false,
  }) async {
    if (address != null && address.isLoopback) {
      throw ArgumentError.value(
        address,
        'address',
        'a loopback address makes a same-phone text; use listenSamePhone()',
      );
    }
    await _checkNotRemoved();
    final local = await LocalListener.bind(
      address: address ?? InternetAddress.anyIPv4,
      port: port,
      seed: _seed,
    );
    Advertising? advertising;
    if (discovery != null && instance != null) {
      try {
        advertising = await discovery.advertise(
          instance: instance,
          port: local.port,
        );
      } on Object {
        await local.close();
        rethrow;
      }
    }
    final joinCode = join ? _JoinCode() : null;
    final bound = address ?? InternetAddress.anyIPv4;
    final addresses =
        bound == InternetAddress.anyIPv4 || bound == InternetAddress.anyIPv6
        ? await _localAddresses()
        : [bound];
    final listener = AxtListener._(
      local,
      advertising,
      local.connections.map(
        (c) => AxtConnection._(
          this,
          c,
          handlers,
          proposals: proposals,
          joinCode: joinCode,
        ),
      ),
      QrPayload(
        signingKey: publicKey,
        local: codeLocal(addresses, local.port),
        join: join,
      ),
    );
    listener._node = this;
    _listeners.add(listener);
    return listener;
  }

  /// Listens for another app on the same phone, on `127.0.0.1` and `::1`
  /// at one port of the system's choice, with a certificate made for this
  /// time of listening (`spec/transports.md`, sections 3.4 and 4.8). The
  /// listener's code is a same-phone text: it holds these loopback
  /// addresses alone (`::1` only where the system has it), and is never a
  /// join code. Nothing is advertised.
  ///
  /// The app hands the code's text, a URI with the scheme `axt`, to the app
  /// its user picks, through the system's chooser or its own list of the
  /// apps registered for `axt`, and to that app alone; never to itself,
  /// since every app that gets the text can connect while the app listens.
  /// Each exchange begins with a new listener and a new text.
  ///
  /// The records of every connection go through [handlers], as in [apply].
  /// The other app's key is met as a first contact: the app asks its user
  /// before [AxtConnection.acceptPeer].
  Future<AxtListener> listenSamePhone({
    required RecordHandlers handlers,
    ProposalHandlers? proposals,
  }) async {
    await _checkNotRemoved();
    final local = await LocalListener.bind(
      address: InternetAddress.loopbackIPv4,
      alsoOn: [InternetAddress.loopbackIPv6],
      seed: _seed,
    );
    final listener = AxtListener._(
      local,
      null,
      local.connections.map(
        (c) => AxtConnection._(this, c, handlers, proposals: proposals),
      ),
      QrPayload(
        signingKey: publicKey,
        local: QrLocal([
          for (final a in local.addresses) a.rawAddress,
        ], local.port),
      ),
    );
    listener._node = this;
    _listeners.add(listener);
    return listener;
  }

  /// The IPv4 addresses of the device on its networks, for its code; none
  /// without a network. A loopback address would make the code a
  /// same-phone text (`spec/transports.md`, section 3.4).
  static Future<List<InternetAddress>> _localAddresses() async {
    final interfaces = await NetworkInterface.list(
      type: InternetAddressType.IPv4,
    );
    return [
      for (final i in interfaces) ...i.addresses.where((a) => !a.isLoopback),
    ];
  }

  /// Connects to the first of [addresses] that answers on [port], such as
  /// those of an app found by discovery. With [expectedKey], the
  /// `signing_key` of a scanned code, the connection ends unless the other
  /// app proves that key.
  ///
  /// Throws [SocketException] when no address answers.
  Future<AxtConnection> connect({
    required List<InternetAddress> addresses,
    required int port,
    required RecordHandlers handlers,
    ProposalHandlers? proposals,
    Uint8List? expectedKey,
  }) async {
    await _checkNotRemoved();
    return AxtConnection._(
      this,
      await LocalConnection.connect(
        addresses: addresses,
        port: port,
        seed: _seed,
        expectedKey: expectedKey,
      ),
      handlers,
      proposals: proposals,
    );
  }

  /// Connects to the app of a scanned [code] on the local network.
  ///
  /// A same-phone text ([QrPayload.samePhone]), handed over by another app
  /// on the same phone, connects to the loopback addresses of its `local`
  /// only, in their order, and to no other of its addresses
  /// (`spec/transports.md`, section 3.4). Its key is not confirmed in
  /// person: the app asks its user before [AxtConnection.acceptPeer], as
  /// for any first contact (`spec/keys.md`, section 3.2). A same-phone
  /// text never joins: a device joins by a code scanned in person.
  ///
  /// With [join], which the app sets only when its user asked to join, the
  /// code must be a join code: the app asks the device that shows it to add
  /// it to that device's set, and the connection reports [Joined] or
  /// [JoinRejected]. A sent request binds the app (`spec/keys.md`, section
  /// 5.2): if the join is not completed and the user no longer wants it,
  /// the app opens the library with a new signing key before it sends
  /// anything else.
  ///
  /// Throws [ArgumentError] for a code without `local`, for a same-phone
  /// text that is a join code, for a join code without [join] and for
  /// [join] with another code; [StateError] for
  /// [join] when the app's set has or had another device; and
  /// [SocketException] when no address answers.
  Future<AxtConnection> connectToCode(
    QrPayload code, {
    required RecordHandlers handlers,
    ProposalHandlers? proposals,
    bool join = false,
  }) async {
    final local = code.local;
    if (local == null) {
      throw ArgumentError.value(code, 'code', 'no local network address');
    }
    final samePhone = code.samePhone;
    if (samePhone && code.join) {
      throw ArgumentError.value(
        code,
        'code',
        'a same-phone text cannot join; a device joins by a code scanned in '
            'person',
      );
    }
    if (code.join != join) {
      throw ArgumentError.value(
        code,
        'code',
        join ? 'not a join code' : 'a join code, and no join was asked for',
      );
    }
    await _checkNotRemoved();
    if (join && (await _ownChain()).isNotEmpty) {
      throw StateError('the app is in a device set already');
    }
    return AxtConnection._(
      this,
      await LocalConnection.connect(
        addresses: [
          for (final address in local.addresses)
            if (!samePhone || isLoopbackAddress(address))
              InternetAddress.fromRawAddress(address),
        ],
        port: local.port,
        seed: _seed,
        expectedKey: code.signingKey,
      ),
      handlers,
      proposals: proposals,
      joinTo: join ? code.signingKey : null,
    );
  }

  /// Checks [file] as a whole and tells what it holds, applying nothing.
  ///
  /// Throws [AxtException] `FILE_REJECTED` for a file rejected as a whole.
  Future<FilePreview> inspect(Uint8List file) async {
    final checked = await checkFile(file);
    final sender = _hex(checked.sender);
    final receiver = await _receiver();
    await receiver.receiveChain(checked.chain);
    String? appName;
    final body = checked.manifest;
    if (body != null) {
      try {
        appName = (await checkManifest(body, 1))['app_name']! as String;
      } on AxtException {
        appName = null;
      }
    }
    final fitting = <String, int>{};
    final manifest = _manifestValue;
    for (final message in checked.records) {
      if (message.envelope.kind != Kind.data) continue;
      final writer =
          checked.schemas[SingleObjectHeader.parse(message.envelope.body)
              .fingerprint]!;
      if (fit(manifest, writer.schemaText, const []).fits) {
        fitting[writer.name] = (fitting[writer.name] ?? 0) + 1;
      }
    }
    final state = receiver.stateOf(sender);
    return FilePreview._(
      file: checked,
      sender: sender,
      shortFingerprint: shortFingerprint(checked.sender),
      appName: appName,
      firstContact: state == KeyState.unknown,
      senderRemoved: state == KeyState.removed,
      fitting: fitting,
    );
  }

  /// Applies the file of [preview], in one transaction of the store.
  ///
  /// A first contact is applied only with [acceptSender]. [onRecord] gets
  /// each record that changes what the app holds; [currentValue] gives the
  /// app's current value of a received record, or null for one its user
  /// deleted.
  Future<FileResult> apply(
    FilePreview preview, {
    required bool acceptSender,
    required Future<void> Function(RecordChange change) onRecord,
    required Future<Map<String, Object?>?> Function(String sender, String id)
    currentValue,
  }) async {
    final forwards = <_ToSibling>[];
    final result = await _applyFile(
      preview,
      onRecord,
      currentValue,
      acceptSender,
      forwards,
    );
    _toSiblings(forwards);
    if (result.removedFromSet) _endForRemoval();
    return result;
  }

  Future<FileResult> _applyFile(
    FilePreview preview,
    Future<void> Function(RecordChange change) onRecord,
    Future<Map<String, Object?>?> Function(String sender, String id)
    currentValue,
    bool acceptSender,
    List<_ToSibling> forwards,
  ) => _transaction(() async {
    final file = preview.file;
    final wasRemoved = await isRemoved();
    final own = await _takeOwnChanges(file.chain);
    final removed = own.removed && !wasRemoved;
    final key = preview.sender;
    final set = await _ownSet();
    if (key == _hex(publicKey) ||
        set.current.contains(key) ||
        set.removed.contains(key)) {
      // A file of the app's own set (sync.md, section 13.4).
      final results = <FileRecordResult>[];
      forwards.addAll(
        await _setStep((device, _) async {
          final before = {
            for (final MapEntry(:key, :value) in device.records.entries)
              key: value.state,
          };
          final out = <Uint8List>[];
          for (final m in file.records) {
            final ref = m.envelope.record!;
            var taken = false;
            if (m.envelope.kind == Kind.data) {
              final fingerprint = SingleObjectHeader.parse(m.envelope.body)
                  .fingerprint;
              final (made, sent) = await device.fileRecord(
                m.bytes,
                file.schemas[fingerprint]!.schemaText,
              );
              taken = made;
              out.addAll(sent);
            }
            results.add(
              FileRecordResult(
                ref.id,
                ref.version,
                taken ? 'APPLIED' : 'IGNORED',
              ),
            );
          }
          await _tellApp(device, before, onRecord);
          return out;
        }),
      );
      return FileResult(true, results, removedFromSet: removed);
    }
    final receiver = await _receiver();
    await receiver.receiveChain(file.chain);
    if (receiver.stateOf(key) == KeyState.unknown) {
      if (!acceptSender) {
        return FileResult(false, const [], removedFromSet: removed);
      }
      receiver.senders.add(KnownSender(key, current: {key}));
    }
    await _saveSenders(receiver);
    if (receiver.stateOf(key) != KeyState.current) {
      return FileResult(true, [
        for (final message in file.records)
          FileRecordResult(
            message.envelope.record!.id,
            message.envelope.record!.version,
            'SENDER_REMOVED',
          ),
      ], removedFromSet: removed);
    }
    final sender = receiver.currentSenderOf(key)!.name;
    // Kept for the extensions of these types that go on with the app's own
    // records (fields.md, section 12.2).
    for (final type in file.schemas.values) {
      if (_readerTypes.containsKey(type.fingerprint)) continue;
      await _store.write(
        _descriptionKey(type.fingerprint),
        utf8.encode(jsonEncode(type.toJson())),
      );
    }
    final held = <String, HeldRecord>{};
    final current = <String, Map<String, Object?>?>{};
    final ids = <String, String>{};
    for (final message in file.records) {
      final String id;
      try {
        id = recordKey(message.envelope.record!.id);
      } on AxtException {
        continue;
      }
      ids[id] = message.envelope.record!.id;
      if (held.containsKey(id)) continue;
      final record = await _heldRecord(sender, id);
      if (record == null) continue;
      held[id] = record;
      current[id] = record.state == HeldState.there
          ? await currentValue(sender, id)
          : null;
    }
    final before = {for (final e in held.entries) e.key: e.value.state};
    final reader = FileReader(
      manifest: _manifestValue,
      readers: _readers,
      current: {_hex(publicKey)},
    );
    final results = await readFileRecords(
      file,
      reader,
      held: held,
      current: current,
      policy: _policy,
    );
    for (final result in results) {
      final applied = result.applied;
      if (applied == null) continue;
      final id = recordKey(result.id);
      await _keepRecord(
        sender,
        id,
        ids[id]!,
        applied,
        before[id],
        _decodedSchema(file, applied),
        onRecord,
      );
    }
    // What the app took from the file goes on to its siblings (sync.md,
    // section 24.2).
    for (final message in file.chain) {
      forwards.addAll(await _takeOfOther(message, null, file: true));
    }
    if (file.manifestMessage case final manifest?) {
      forwards.addAll(await _takeOfOther(manifest, null, file: true));
    }
    for (final (i, result) in results.indexed) {
      if (result.applied == null) continue;
      final message = file.records[i];
      final text = message.envelope.kind == Kind.data
          ? file
                .schemas[SingleObjectHeader.parse(message.envelope.body)
                    .fingerprint]!
                .schemaText
          : null;
      forwards.addAll(await _takeOfOther(message.bytes, text, file: true));
    }
    return FileResult(true, results, removedFromSet: removed);
  });

  /// What the app holds of the record [id] of [sender], or null.
  Future<HeldRecord?> _heldRecord(String sender, String id) async {
    final stored = await _store.read('record/$sender/$id');
    if (stored == null) return null;
    final json = _decode(stored)! as Map<String, Object?>;
    return HeldRecord(
      version: json['version']! as int,
      state: HeldState.values.byName(json['state']! as String),
      type: json['type'] as String?,
      taken: json['taken'] as Map<String, Object?>?,
    );
  }

  /// Keeps [applied] for the record [id] (as sent: [rawId]) of [sender],
  /// [before] its state before, decoded with [schema], and hands the app
  /// what changes for it.
  Future<void> _keepRecord(
    String sender,
    String id,
    String rawId,
    Applied applied,
    HeldState? before,
    Schema? schema,
    Future<void> Function(RecordChange change) onRecord,
  ) async {
    await _store.write(
      'record/$sender/$id',
      _encode({
        'version': applied.held.version,
        'state': applied.held.state.name,
        'type': applied.held.type,
        'taken': applied.held.taken,
      }),
    );
    await _index(sender, id, applied.value, schema);
    if (applied.outcome == Outcome.applied ||
        applied.outcome == Outcome.merged ||
        applied.outcome == Outcome.withdrawn) {
      await onRecord(
        RecordChange(
          sender: sender,
          id: rawId,
          type: applied.held.type,
          value: applied.value,
          outcome: applied.outcome,
          kind: _kindOf(applied, before),
        ),
      );
    }
  }

  static String _descriptionKey(int fingerprint) =>
      'description/${fingerprint.toUnsigned(64).toRadixString(16).padLeft(16, '0')}';

  /// Adds to [schemas] the types of the extensions in [value], a record of
  /// [schema], whose descriptions the app knows as readers or the library
  /// kept from received files: each found by the fingerprint in the
  /// extension's `data`, and only where its full name is the extension's
  /// name (fields.md, section 12.2). An extension of a type not found goes
  /// without its description.
  Future<void> _addExtensionTypes(
    Schema schema,
    Map<String, Object?> value,
    Map<int, TypeDescription> schemas,
  ) async {
    for (final MapEntry(key: list, value: key) in elementListsOf(
      schema,
    ).entries) {
      if (key != ElementKey.name) continue;
      for (final element in value[list]! as List<Object?>) {
        final extension = element! as Map<String, Object?>;
        final int fingerprint;
        try {
          fingerprint = SingleObjectHeader.parse(
            extension['data']! as Uint8List,
          ).fingerprint;
        } on DecodeException {
          continue;
        }
        if (schemas.containsKey(fingerprint)) continue;
        var type = _readerTypes[fingerprint];
        if (type == null) {
          final kept = await _store.read(_descriptionKey(fingerprint));
          if (kept == null) continue;
          type = TypeDescription.fromJson(jsonDecode(utf8.decode(kept)));
        }
        if (type.name == extension['name']) schemas[fingerprint] = type;
      }
    }
  }

  /// What happened to a record that was [before] in the receiver, as the
  /// app sees it.
  static RecordChangeKind _kindOf(Applied applied, HeldState? before) {
    if (applied.outcome == Outcome.withdrawn) return RecordChangeKind.withdrawn;
    if (applied.value == null) return RecordChangeKind.deleted;
    return before == null || before == HeldState.there
        ? RecordChangeKind.changed
        : RecordChangeKind.undeleted;
  }

  /// The schema a received record was decoded with: the reader's, or the
  /// writer's.
  Schema? _decodedSchema(CheckedFile file, Applied applied) {
    final type = applied.held.type;
    final reader = type == null ? null : _readers[type];
    if (reader != null) return parseTypeSchema(reader);
    for (final writer in file.schemas.values) {
      if (writer.name == type) return writer.schema;
    }
    return null;
  }

  /// Keeps the relations with a record target of the record [id] of
  /// [sender], whose [value] has [schema]; none for a record that is gone.
  Future<void> _index(
    String sender,
    String id,
    Map<String, Object?>? value,
    Schema? schema,
  ) async {
    // A record that stays, read with no schema here, keeps what is kept.
    if (value != null && schema == null) return;
    final key = 'relations/$sender/$id';
    final relations = value == null
        ? const <Map<String, Object?>>[]
        : recordTargets(schema!, value);
    if (relations.isEmpty) {
      await _store.delete(key);
    } else {
      await _store.write(key, _encode(relations));
    }
  }

  Future<(RelationResolver, List<HeldRelation>)> _resolver() async {
    final receiver = await _receiver();
    final ownName = _hex(publicKey);
    final own = KnownSender(ownName, current: {ownName});
    final emptyBody = _hex(crypto.sha256.convert(const <int>[]).bytes);
    for (final key in await _store.list('own/')) {
      final json = _decode((await _store.read(key))!)! as Map<String, Object?>;
      own.records[key.substring(4)] = KeptRecord(
        json['version']! as int,
        json['digest'] == emptyBody ? RecordState.tombstone : RecordState.there,
      );
    }
    for (final key in await _store.list('record/')) {
      final cut = key.lastIndexOf('/');
      final name = receiver.senderNamed(key.substring(7, cut));
      final sender = receiver.senders.where((s) => s.name == name).firstOrNull;
      if (sender == null) continue;
      final json = _decode((await _store.read(key))!)! as Map<String, Object?>;
      final kept = KeptRecord(
        json['version']! as int,
        json['state'] == HeldState.there.name
            ? RecordState.there
            : RecordState.tombstone,
      );
      final id = key.substring(cut + 1);
      if ((sender.records[id]?.version ?? 0) < kept.version) {
        sender.records[id] = kept;
      }
    }
    final held = <HeldRelation>[];
    for (final key in await _store.list('relations/')) {
      final cut = key.lastIndexOf('/');
      final holder = key.substring(10, cut);
      for (final r
          in (_decode((await _store.read(key))!)! as List<Object?>)
              .cast<Map<String, Object?>>()) {
        held.add((
          id: r['id']! as String,
          holderSender: holder,
          holderId: key.substring(cut + 1),
          targetSender: r['sender'] as String?,
          targetId: r['target']! as String,
        ));
      }
    }
    return (RelationResolver(receiver, own), held);
  }

  /// The record that a relation of the record of [holderSender] points at,
  /// with [target] the relation's `target` as the record's value holds it;
  /// null while it does not resolve (`spec/records.md`, section 10.2).
  Future<RecordAddress?> resolve(
    String holderSender,
    Map<String, Object?> target,
  ) async {
    final id = target['id'];
    if (id is! String) return null;
    final sender = target['sender'];
    final (resolver, _) = await _resolver();
    final resolution = resolver.resolve((
      id: '',
      holderSender: holderSender,
      holderId: '',
      targetSender: sender is Uint8List ? _hex(sender) : null,
      targetId: id,
    ));
    return resolution.resolved
        ? RecordAddress(resolution.sender!, recordKey(id))
        : null;
  }

  /// The relations of the records the app holds, of every sender and its
  /// own, that resolve to the record [id] of [sender] (section 10.1).
  Future<List<Link>> linkedFrom(String sender, String id) async {
    final (resolver, held) = await _resolver();
    final key = recordKey(id);
    final name = resolver.receiver.senderNamed(sender);
    return [
      for (final linked in resolver.linkedFrom(held))
        if (linked.sender == name && linked.id == key)
          for (final f in linked.from)
            (holder: RecordAddress(f.sender, f.id), relation: f.relation),
    ];
  }

  /// The next stamp of the app, from one counter with its set device
  /// (`spec/sync.md`, section 2.2).
  Future<int> _stamp() async {
    final device = await _heldSet();
    final stored = await _store.read('stamp');
    final highest = max(
      stored == null ? 0 : _decode(stored)! as int,
      device?.highest ?? 0,
    );
    final stamp = nextStamp(
      highest,
      nowMs: _clock().millisecondsSinceEpoch,
      random: _random.nextInt(32768),
    );
    if (device != null) {
      device.highest = stamp;
      await _saveSet(device);
    }
    await _store.write('stamp', _encode(stamp));
    return stamp;
  }

  /// The message of [kind], signed, as in a file: without the
  /// single-object header of the envelope.
  Future<Uint8List> _sign(Kind kind, RecordRef? record, Uint8List body) async =>
      Uint8List.sublistView(await _signLive(kind, record, body), 10);

  /// The live message of [kind], signed.
  Future<Uint8List> _signLive(
    Kind kind,
    RecordRef? record,
    Uint8List body,
  ) async {
    await _checkNotRemoved();
    final unsigned = encodeMessage(
      Envelope(
        kind: kind,
        sender: publicKey,
        record: record,
        body: body,
        signature: Uint8List(64),
      ),
    );
    final signature = await ed25519.sign(
      _seed,
      signedBytesOfLiveMessage(unsigned),
    );
    return unsigned..setAll(unsigned.length - 64, signature);
  }

  /// The version of the app's own record [id] with the content [digest]: the
  /// version it has, or a new state stamp when the content changed.
  Future<int> _versionOf(String id, String digest) async {
    final stored = await _store.read('own/$id');
    final json = stored == null
        ? null
        : _decode(stored)! as Map<String, Object?>;
    if (json != null && json['digest'] == digest) {
      return json['version']! as int;
    }
    final version = await _stamp();
    await _store.write(
      'own/$id',
      _encode({'version': version, 'digest': digest}),
    );
    return version;
  }

  /// The kind, the record and the body of the message of [record], one of
  /// the app's own records, to [to] (a receiver's key in hex) or into an
  /// export; keeps its version and what was sent, and adds its type to
  /// [schemas].
  ///
  /// A record of the app's set goes as its state is on the set device, under
  /// its state stamp (`spec/sync.md`, section 5.1); null for one that
  /// section does not let go.
  Future<(Kind, RecordRef, Uint8List)?> _outgoing(
    OutgoingRecord record, {
    required String? to,
    required Set<String> sharedIds,
    required bool ownUser,
    required Map<int, TypeDescription> schemas,
  }) async {
    final id = recordKey(record.id);
    var value = record.value;
    var recordType = record.type;
    int? setVersion;
    final device = await _heldSet();
    final held = device?.records[id];
    if (held != null) {
      recordType ??= _typeNamed(device!, held.type);
      final type = recordType;
      if (type == null || held.incomplete || device!.heldBack(held)) {
        return null;
      }
      final message = sync.recordMessage(
        held.state,
        writerFields: {for (final f in type.schema.fields) f.name},
        writerVersion: sync.axtVersionOf(type.schema),
        versionOf: (fp) => switch (_SetSync._schemaOf(device, fp)) {
          final schema? => sync.axtVersionOf(schema),
          null => 0,
        },
      );
      if (message == null) return null;
      setVersion = message.version;
      value = message.kind == sync.MessageKind.data
          ? _valueOf(device, held, held.state)
          : null;
    }
    final Kind kind;
    final Uint8List body;
    Uint8List whole;
    if (value == null) {
      kind = Kind.delete;
      body = whole = Uint8List(0);
    } else {
      kind = Kind.data;
      final type = recordType!;
      schemas[type.fingerprint] = type;
      final codec = AvroCodec(writer: type.schema);
      // The version follows the record whole, whatever goes along.
      whole = codec.encodeSingleObject(value);
      body = record.withLinks || ownUser
          ? whole
          : codec.encodeSingleObject(
              withoutLinks(
                type.schema,
                value,
                shared: sharedIds,
                ownKeys: {_hex(publicKey)},
              ),
            );
    }
    await _index(_hex(publicKey), id, value, recordType?.schema);
    final digest = _hex(crypto.sha256.convert(whole).bytes);
    if (setVersion != null && to != null) {
      setVersion = await _shareAgain(device!, id, setVersion, to);
    }
    var version = setVersion ?? await _versionOf(id, digest);
    if (setVersion != null) {
      await _store.write(
        'own/$id',
        _encode({'version': setVersion, 'digest': digest}),
      );
    }
    final withdrawal = to == null
        ? null
        : await _store.read('withdrawal/$to/$id');
    if (setVersion == null &&
        withdrawal != null &&
        (_decode(withdrawal)! as int) >= version) {
      // Shared again: a version above the withdrawal (shares.md, 6.2).
      version = await _stamp();
      await _store.write(
        'own/$id',
        _encode({'version': version, 'digest': digest}),
      );
    }
    if (to != null) {
      // Sending the record again supersedes its last withdrawal.
      await _store.delete('withdrawal/$to/$id');
      await _store.write(
        'sent/$to/$id',
        _encode({'kind': kind.symbol, 'id': record.id}),
      );
    }
    return (kind, RecordRef(record.id, version), body);
  }

  /// The version of the record [id] of the set toward [to], whose state
  /// stamp is [version]: where the record was withdrawn from [to] at that
  /// version or above, it is shared again and takes a new state stamp after
  /// the versions of all its withdrawals (`spec/shares.md`, section 6.2;
  /// `spec/sync.md`, section 3.3, occasion 8).
  Future<int> _shareAgain(
    SetDevice device,
    String id,
    int version,
    String to,
  ) async {
    final last = await _store.read('withdrawal/$to/$id');
    if (last == null || (_decode(last)! as int) < version) return version;
    final withdrawals = <int>[
      for (final key in await _store.list('withdrawal/'))
        if (key.endsWith('/$id')) _decode((await _store.read(key))!)! as int,
    ];
    final held = device.records[id]!;
    final stamped = sync.withdrawalStamp(
      shareAgain: true,
      stateStamp: held.state.stateStamp,
      withdrawals: withdrawals,
      nowMs: _clock().millisecondsSinceEpoch,
      highest: device.highest,
      r: _random.nextInt(32768),
    );
    final stamp = stamped.version;
    if (stamp == null) {
      throw StateError('no stamp is left for the record shared again');
    }
    held.state = held.state.withStateStamp(stamp);
    device.highest = stamped.highest;
    await _saveSet(device);
    return stamp;
  }

  /// Writes an AXT file of [shared], the app's records shared with
  /// [receiver] now, the key of an app of another user; or, with [receiver]
  /// null, an export of the records its user chose.
  ///
  /// For a receiver, the file also holds the `WITHDRAW` of every record that
  /// was sent to it before and is no longer shared with it
  /// (`spec/shares.md`, sections 5.3 and 8.2).
  ///
  /// A record goes without its links (`spec/shares.md`, section 19.1) unless
  /// it is [OutgoingRecord.withLinks], or [ownUser] says that the receiver
  /// is an app of the app's own user, which gets every record whole.
  Future<Uint8List> writeFile(
    List<OutgoingRecord> shared, {
    Uint8List? receiver,
    bool ownUser = false,
  }) => _transaction(() async {
    final sharedIds = {
      for (final record in shared)
        if (record.value != null) record.id,
    };
    final datums = <Uint8List>[];
    final schemas = <int, TypeDescription>{};
    final manifest = AvroCodec(writer: axtSchema('axt.Manifest'))
        .encodeSingleObject(await _revisedManifest());
    // A file of a device with a chain begins with it (keys.md, 5.4).
    for (final message in await _ownChain()) {
      datums.add(Uint8List.sublistView(message, 10));
    }
    datums.add(await _sign(Kind.manifest, null, manifest));
    final to = receiver == null ? null : _hex(receiver);
    final ids = <String>{};
    for (final record in shared) {
      ids.add(recordKey(record.id));
      final outgoing = await _outgoing(
        record,
        to: to,
        sharedIds: sharedIds,
        ownUser: ownUser,
        schemas: schemas,
      );
      if (outgoing == null) continue;
      final (kind, ref, body) = outgoing;
      datums.add(await _sign(kind, ref, body));
    }
    if (to != null) {
      for (final key in await _store.list('sent/$to/')) {
        final id = key.substring('sent/$to/'.length);
        if (ids.contains(id)) continue;
        final sent =
            _decode((await _store.read(key))!)! as Map<String, Object?>;
        final withdrawal = await _store.read('withdrawal/$to/$id');
        final int version;
        if (sent['kind'] == 'DATA') {
          version = await _stamp();
          await _store.write('withdrawal/$to/$id', _encode(version));
        } else if (withdrawal != null) {
          version = _decode(withdrawal)! as int;
        } else {
          continue;
        }
        final body = AvroCodec(writer: axtSchema('axt.Withdraw'))
            .encodeSingleObject({'to': receiver});
        datums.add(
          await _sign(
            Kind.withdraw,
            RecordRef(sent['id']! as String, version),
            body,
          ),
        );
        await _store.write(
          key,
          _encode({'kind': 'WITHDRAW', 'id': sent['id']}),
        );
      }
    }
    for (final record in shared) {
      if (record.value case final value? when record.type != null) {
        await _addExtensionTypes(record.type!.schema, value, schemas);
      }
    }
    final schemasText = schemas.isEmpty
        ? null
        : utf8.encode(
            jsonEncode([for (final t in schemas.values) t.fileEntry]),
          );
    final signature = await ed25519.sign(
      _seed,
      fileHeaderSignedBytes(publicKey, schemasText),
    );
    return writeContainer(
      {
        'avro.schema': utf8.encode(axtSchemaText('axt.Envelope')),
        'axt.schemas': ?schemasText,
        'axt.sender': ascii.encode(_hex(publicKey)),
        'axt.signature': ascii.encode(_hex(signature)),
      },
      datums,
      syncMarker: Uint8List.fromList([
        for (var i = 0; i < 16; i++) _random.nextInt(256),
      ]),
    );
  });
}

/// The `local` of a listener's code: the first [addresses] the code holds,
/// none of them a loopback address, which would make the code a same-phone
/// text (`spec/transports.md`, section 3.4); null when none is left.
QrLocal? codeLocal(List<InternetAddress> addresses, int port) {
  final kept = [
    for (final a in addresses)
      if (!a.isLoopback) a.rawAddress,
  ].take(limit('transports.qr_addresses')).toList();
  return kept.isEmpty ? null : QrLocal(kept, port);
}
