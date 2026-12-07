/// One device of a device set with its siblings: the `CHANGE`, `RESYNC`,
/// `FORWARD` and the offers between them, and what the set got from other
/// apps (AXT `spec/sync.md`, sections 7 to 13 and 17 to 25; `spec/shares.md`,
/// sections 13 to 18 for proposals).
///
/// The relay is not modelled as a transport: a sibling reached through it is
/// one whose messages may be lost, which the device learns only from the
/// time that passes (sections 10.1 and 11.3).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:avro/avro.dart';
import 'package:crypto/crypto.dart' as crypto;

import 'bricks.dart' show Description, decodeDescription, encodeDescription;
import 'device_sets.dart' show DeviceChange;
import 'ed25519.dart' as ed25519;
import 'envelope.dart';
import 'errors.dart';
import 'limits.dart';
import 'manifest.dart' show checkManifest;
import 'record_decoder.dart';
import 'records.dart' show sameValue;
import 'signing.dart';
import 'sync.dart';
import 'type_description.dart';

/// How long a device keeps a `CHANGE` or a `FORWARD` it sent, in days
/// (sync.md, sections 10.1 and 20.2).
final int keepDays = limit('transports.longest_holding') ~/ 86400;

/// The holding time of a relay in days (sync.md, sections 10.3 and 11.3).
final int holdingDays = limit('transports.holding') ~/ 86400;

final int _maxAckRecords = limit('protocol.ack_records');
final int _maxOfferTypes = limit('protocol.offer_types');
final int _maxErrorRecordId = limit('protocol.error_record_id');
final int _maxChangeFields = limit('sync.change_fields');
final int _maxChangeName = limit('sync.change_field_name');
final int _maxChangeType = limit('sync.change_type');
final int _maxSchemaBytes = limit('envelope.schema');
final int _maxSchemaDepth = limit('envelope.schema_depth');
final int _maxProposalFields = limit('shares.proposal_fields');
final int _maxProposalName = limit('shares.proposal_field_name');

/// The kinds of the messages a set forwards (sync.md, section 18.1).
const Set<Kind> _forwarded = {
  Kind.manifest,
  Kind.data,
  Kind.delete,
  Kind.withdraw,
  Kind.proposal,
  Kind.deviceAdd,
  Kind.deviceRemove,
};

/// The kinds that carry `record`.
const Set<Kind> _withRecord = {
  Kind.data,
  Kind.delete,
  Kind.withdraw,
  Kind.proposal,
  Kind.proposalReply,
};

const Set<Kind> _recordMessages = {Kind.data, Kind.delete, Kind.withdraw};

final RegExp _uuidText = RegExp(
  r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
);

final RegExp _fullName = RegExp(
  r'^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$',
);

/// An id as the key by which a device orders and finds it: the UUID in
/// lower case, which orders as its 128-bit value; null for a text that is no
/// UUID, and for the nil and the max UUID (records.md, section 2).
String? uuidKey(String text) {
  if (!_uuidText.hasMatch(text)) return null;
  final key = text.toLowerCase();
  if (key == '00000000-0000-0000-0000-000000000000' ||
      key == 'ffffffff-ffff-ffff-ffff-ffffffffffff') {
    return null;
  }
  return key;
}

String _hex(List<int> bytes) =>
    [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')].join();

Uint8List _unhex(String hex) => Uint8List.fromList([
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);

/// The SHA-256 by which a device identifies a kept message (sync.md,
/// section 20.1), as hexadecimal text.
String shaOf(List<int> data) => _hex(crypto.sha256.convert(data).bytes);

/// The fingerprint of a schema text, as hexadecimal text of its 8 bytes.
String fingerprintOf(String text) =>
    _hex(crc64ToBytes(parseTypeSchema(text).crc64));

/// A message that fails a check, with the error code that reports it.
final class _Reject implements Exception {
  _Reject(this.code, {this.fingerprint, this.field, this.report = true});

  final String code;

  final Uint8List? fingerprint;

  final String? field;

  final bool report;

  /// Whether it is the `NOT_ACCEPTED` of a removed key whose removal the
  /// sibling has not shown to have (section 19.2).
  bool removedKey = false;
}

/// A record of the set or an owner's layer: [serial] is 0 for a record of
/// the set and the serial of its sender for a layer; [key] is the record's
/// id as [uuidKey] gives it.
typedef Ref = ({int serial, String key});

/// A field state with its name, a part of a state (sync.md, section 3).
typedef NamedField = (String, FieldState);

/// The parts of a state: its field states with their names, its removal and
/// its keep.
Set<Object> partsOf(SyncState state) => {
  for (final e in state.fields.entries) (e.key, e.value),
  ?state.removal,
  ?state.keep,
};

/// What a `CHANGE` of a record carries besides its state stamp (sync.md,
/// section 10.2).
final class _Content {
  _Content(this.whole, this.removal, this.fields, this.keep);

  final bool whole;

  final Removal? removal;

  final Set<NamedField> fields;

  final Keep? keep;

  /// The parts as a device keeps them for a `CHANGE` it sent (section 10.1).
  Set<Object> get marks => {...fields, ?removal, ?keep};

  /// Whether [other] carries the same.
  bool same(_Content other) =>
      other.whole == whole &&
      other.removal == removal &&
      other.keep == keep &&
      other.fields.length == fields.length &&
      other.fields.containsAll(fields);
}

/// A record of the set on a device: its type, its state and what the device
/// keeps beside it (sync.md, section 3). Persisted.
final class SetRecord {
  SetRecord(
    this.type,
    this.state, {
    this.siblingStamp,
    this.toPass,
    this.incomplete = false,
  });

  /// The full name of its type.
  String type;

  SyncState state;

  /// The highest state stamp of the record seen from a sibling.
  int? siblingStamp;

  /// The version to pass (section 5.3).
  int? toPass;

  /// Whether the device holds the record incompletely (section 4.3).
  bool incomplete;

  /// No `CHANGE` of it has gone since a restore (section 3.3, occasion 7).
  bool restored = false;

  /// The field states never stamped that it held when the device restored a
  /// backup (section 12.1).
  Map<String, FieldState> unstamped = {};
}

/// What a device keeps for one sibling and one record (sync.md, section
/// 10.1). [known] and [delivered] are persisted; the rest is what the
/// device needs to follow sections 10.2 and 10.3 in one run.
final class SiblingRecord {
  SiblingRecord({this.known = false, Set<Object>? delivered, this.want = true})
    : delivered = delivered ?? {};

  /// Whether the record is known to the sibling.
  bool known;

  /// The parts delivered to the sibling.
  Set<Object> delivered;

  (int, _Content)? _last;

  (String, int)? _flight;

  /// Whether the device has a reason of section 10.3 to send a `CHANGE`.
  bool want;

  int? _settled;

  bool _barred = false;

  bool _fresh = false;

  bool _waiting = false;

  int _unknowns = 0;
}

/// The sender's layer of a received record and its kept message (sync.md,
/// sections 17.1 and 20.1). Persisted.
final class SenderLayer {
  SenderLayer(
    this.type,
    this.version,
    this.message, {
    required this.there,
    this.schema,
    Map<String, Uint8List>? values,
    this.beside,
  }) : values = values ?? {};

  /// The full name of its type; null for a tombstone of an id the device
  /// did not have.
  final String? type;

  /// The receiver's version.
  final int version;

  /// False for a tombstone.
  final bool there;

  /// The record message that brought the receiver's version.
  final Uint8List message;

  /// For a `DATA`, the text of the writer schema of its body.
  final String? schema;

  /// For a `DATA`, the bytes of each top-level field of its body.
  final Map<String, Uint8List> values;

  /// For a tombstone, the `DATA` beside it, or null.
  SenderLayer? beside;

  /// The kind of the kept message.
  Kind get kind => decodeMessage(message).kind;

  SenderLayer _replaced(
    Uint8List raw,
    String? text,
    Map<String, Uint8List> v,
  ) => SenderLayer(
    type,
    version,
    raw,
    there: there,
    schema: text,
    values: v,
    beside: beside,
  );
}

/// A kept `PROPOSAL` (shares.md, section 17.1).
final class _Proposal {
  _Proposal(this.message, this.record, this.day, {required this.shown});

  final Uint8List message;

  /// The key of the record of the set it is about.
  final String record;

  /// The day the device took it.
  final int day;

  /// Whether the device showed it then or since.
  final bool shown;
}

/// A known sender other than the device's own set, with what the device
/// keeps of it in order to pass it on (sync.md, section 20.1). Persisted.
final class OtherSender {
  OtherSender(this.serial, this.first);

  /// Its keys are with the device under this number.
  final int serial;

  /// The key by which the device first knew it: the `origin` of its layers
  /// (section 21.3).
  final String first;

  /// The additions and removals applied, in that order.
  final List<Uint8List> chain = [];

  /// The kept `MANIFEST` of each current key, with its revision.
  final Map<String, (int, Uint8List)> manifests = {};

  /// The sender's layer of each record, by its key.
  final Map<String, SenderLayer> records = {};

  /// The id of each record as text.
  final Map<String, String> ids = {};

  /// The schema texts kept for its records, by fingerprint (section 21.4).
  final Map<String, String> schemas = {};

  /// The keys whose kept manifest came from the key itself in a live
  /// connection (section 19.4).
  final Set<String> live = {};

  /// How the device came to know it (section 19.2): null by its own user,
  /// otherwise by forwards of these siblings.
  Set<String>? knownBy;

  final Map<String, _Proposal> _proposals = {};

  /// Its kept messages in the order in which they are forwarded (section
  /// 20.3): the chain, the manifests, the record messages, each `DATA` with
  /// its schema text, and the proposals.
  List<(Uint8List, String?)> kept() {
    final out = <(Uint8List, String?)>[for (final m in chain) (m, null)];
    for (final k in manifests.keys.toList()..sort()) {
      out.add((manifests[k]!.$2, null));
    }
    for (final k in records.keys.toList()..sort()) {
      final beside = records[k]!.beside;
      if (beside != null) out.add((beside.message, beside.schema));
      out.add((records[k]!.message, records[k]!.schema));
    }
    for (final k in _proposals.keys.toList()..sort()) {
      out.add((_proposals[k]!.message, null));
    }
    return out;
  }
}

/// The keys of a sender in the device's book (keys.md, section 3.3).
final class _BookSender {
  _BookSender(this.serial, this.current, [List<String>? removed])
    : removed = removed ?? [];

  final int serial;

  final List<String> current;

  final List<String> removed;

  bool get single => current.length == 1 && removed.isEmpty;

  _BookSender copy() => _BookSender(serial, [...current], [...removed]);
}

/// The results of the table of keys.md, section 5.5.
enum _Place { applied, ignored, rejected, notPlaced, refused }

/// The senders a device knows with their keys, and its refused keys
/// (keys.md, sections 3.3, 3.4 and 5.5).
final class _Book {
  _Book(this.refused);

  final List<_BookSender> senders = [];

  final List<String> refused;

  _BookSender? senderOf(String key) {
    for (final s in senders) {
      if (s.current.contains(key) || s.removed.contains(key)) return s;
    }
    return null;
  }

  /// What a key is: `current`, `removed`, `refused` or `unknown`.
  String keyState(String key) {
    if (refused.contains(key)) return 'refused';
    final s = senderOf(key);
    if (s == null) return 'unknown';
    return s.current.contains(key) ? 'current' : 'removed';
  }

  _Book copy() =>
      _Book([...refused])..senders.addAll(senders.map((s) => s.copy()));

  /// Steps 3 and 4 of keys.md, section 5.5, for a message that passed steps
  /// 1 and 2.
  _Place place(bool add, String signer, String device) {
    if (refused.contains(signer)) return _Place.refused;
    final s = senderOf(signer);
    final t = senderOf(device);
    if (s == null) {
      if (add && t != null && t.current.contains(device)) {
        t.current.add(signer);
        return _Place.applied;
      }
      return _Place.notPlaced;
    }
    final signerCurrent = s.current.contains(signer);
    if (identical(t, s)) {
      if (s.removed.contains(device) || add) return _Place.ignored;
      if (!signerCurrent) return _Place.rejected;
      s.current.remove(device);
      s.removed.add(device);
      return _Place.applied;
    }
    if (!add) return signerCurrent ? _Place.ignored : _Place.rejected;
    if (!signerCurrent) return _Place.rejected;
    if (refused.contains(device) || (t != null && t.removed.contains(device))) {
      return _Place.rejected;
    }
    if (t == null) {
      s.current.add(device);
      return _Place.applied;
    }
    if (t.single) {
      s.current.addAll(t.current);
      senders.remove(t);
    } else if (s.single) {
      t.current.addAll(s.current);
      senders.remove(s);
    } else {
      return _Place.rejected;
    }
    return _Place.applied;
  }
}

/// A forward a device sent a sibling that has neither an outcome nor a
/// settling error (sync.md, section 20.2).
typedef _SentForward = ({String hash, int day, String id, int serial});

/// A removal of another sender that the device keeps to try it again
/// (sync.md, section 19.3).
typedef _Early = ({
  Uint8List raw,
  String signer,
  String device,
  bool add,
  String? sibling,
});

/// What the device does with a `DELETE` or a `WITHDRAW` of another app that
/// meets the owner's values (records.md, section 6.4; sync.md, section
/// 22.3).
enum OnDelete { delete, keep, ask }

/// The injected sources of a step: the clock and the random parts of the
/// stamps the device takes in it.
final class _Clock {
  int nowMs = 0;

  List<int> r = [];
}

/// One device of a device set (sync.md, sections 7 to 13 and 17 to 24).
///
/// What it persists between sessions: its [highest] stamp, the [records] of
/// the set with what it keeps for each sibling ([siblingRecord]), the known
/// senders with their kept messages and owner's layers, its refused and
/// forgotten keys, the kept manifests of its siblings and what it passed
/// on, and the requests of each sibling it acted on. What it keeps for one
/// channel only: the offers in both directions and the requests and
/// messages that have no outcome yet. The clock, the random parts of the
/// stamps and the ids of offers, requests and forwards are given to it.
final class SetDevice {
  SetDevice._(
    this._seed,
    this.key,
    this.keyHex,
    List<String> siblings, {
    required this.highest,
    required Iterable<String> removed,
    required Iterable<String> others,
    required Iterable<String> gone,
    required Iterable<String> refused,
    required Iterable<String> relay,
    required this.offerIds,
    required this.requestIds,
    required this.forwardIds,
    required this.onDelete,
    required this.onWithdraw,
    required Map<String, String> schemas,
    required Map<String, Description> descriptions,
    required this.knownSchemas,
  }) : siblings = [...siblings],
       removed = {...removed},
       _gone = {...gone},
       _relay = {...relay},
       _book = _Book([...refused, ...gone]),
       _others = [...others],
       _schemas = {...schemas},
       _descriptions = {...descriptions} {
    for (final s in siblings) {
      _channel(s);
    }
    for (final other in _others) {
      _newSender(other);
    }
  }

  /// A device with the signing key [seed] and the current keys [siblings]
  /// of its set other than its own; [descriptions] are those of the schemas
  /// it holds, [knownSchemas] further schema texts it shows records with.
  static Future<SetDevice> create(
    Uint8List seed,
    List<String> siblings, {
    int highest = 0,
    Iterable<String> removed = const [],
    Iterable<String> others = const [],
    Iterable<String> gone = const [],
    Iterable<String> refused = const [],
    Iterable<String> relay = const [],
    List<String> offerIds = const [],
    List<String> requestIds = const [],
    List<String> forwardIds = const [],
    List<Description> descriptions = const [],
    OnDelete onDelete = OnDelete.delete,
    OnDelete? onWithdraw,
    Map<String, String> knownSchemas = const {},
  }) async {
    final key = await ed25519.publicKeyOf(seed);
    final schemas = <String, String>{};
    final byFp = <String, Description>{};
    for (final d in descriptions) {
      final type = TypeDescription.of(d);
      final fp = fingerprintOf(type.schemaText);
      schemas[fp] = type.schemaText;
      byFp[fp] = d;
    }
    return SetDevice._(
      seed,
      key,
      _hex(key),
      siblings,
      highest: highest,
      removed: removed,
      others: others,
      gone: gone,
      refused: refused,
      relay: relay,
      offerIds: [...offerIds],
      requestIds: [...requestIds],
      forwardIds: [...forwardIds],
      onDelete: onDelete,
      onWithdraw: onWithdraw ?? onDelete,
      schemas: schemas,
      descriptions: byFp,
      knownSchemas: knownSchemas,
    );
  }

  /// The whole state of the device as bytes, from which [fromSnapshot]
  /// rebuilds an equal device: everything it holds except its signing key,
  /// the clock and random parts of the next step, and its parsed schemas.
  ///
  /// The bytes are UTF-8 JSON with bytes as hexadecimal text; maps, sets
  /// and lists keep their order, so a device rebuilt from them takes the
  /// same steps and gives the same snapshot.
  Uint8List snapshot() => utf8.encode(
    jsonEncode(<String, Object?>{
      'format': 1,
      'siblings': siblings,
      'removed': [...removed],
      'gone': [..._gone],
      'relay': [..._relay],
      'book': {
        'refused': _book.refused,
        'senders': [
          for (final s in _book.senders) [s.serial, s.current, s.removed],
        ],
      },
      'others': _others,
      'offer_ids': offerIds,
      'request_ids': requestIds,
      'forward_ids': forwardIds,
      'on_delete': onDelete.name,
      'on_withdraw': onWithdraw.name,
      'known_schemas': knownSchemas,
      'highest': highest,
      'day': day,
      'schemas': _schemas,
      'descriptions': {
        for (final e in _descriptions.entries)
          e.key: _hex(encodeDescription(e.value)),
      },
      'records': {
        for (final e in records.entries) e.key: _setRecordJson(e.value),
      },
      'ids': _ids,
      'kept': [
        for (final e in _kept.entries)
          [e.key.$1, _refJson(e.key.$2), _siblingRecordJson(e.value)],
      ],
      'senders': [for (final s in _senders.values) _otherSenderJson(s)],
      'serial': _serial,
      'layers': [
        for (final e in _layers.entries)
          [_refJson(e.key), _setRecordJson(e.value)],
      ],
      'forgotten': [
        for (final f in _forgotten) [f.origin, f.current, f.removed],
      ],
      'intro_waits': [..._introWaits],
      'later': [
        for (final e in _later.entries)
          [
            _refJson(e.key),
            e.value.signer,
            e.value.id,
            e.value.version,
            e.value.kind.name,
          ],
      ],
      'early': [
        for (final e in _early)
          [_hex(e.raw), e.signer, e.device, e.add, e.sibling],
      ],
      'offered': _offered,
      'accepted': _setsJson(_accepted),
      'declined': _setsJson(_declined),
      'pending': {
        for (final e in _pending.entries)
          e.key: {
            for (final p in e.value.entries) p.key: [p.value.$1, p.value.$2],
          },
      },
      'sent': {
        for (final e in _sent.entries)
          e.key: [
            for (final s in e.value.entries)
              [
                s.key.$1,
                s.key.$2,
                [for (final p in s.value.$1) _partJson(p)],
                s.value.$2,
                _refJson(s.value.$3),
              ],
          ],
      },
      'acks': _acks,
      'requests': {
        for (final e in _requests.entries) e.key: [e.value.$1, e.value.$2],
      },
      'asked': _asked,
      'answered': _answered,
      'restored': _restored,
      'acted': _acted,
      'answering': _answering,
      'left': {
        for (final e in _left.entries)
          e.key: [for (final r in e.value) _refJson(r)],
      },
      'manifests': {
        for (final e in manifests.entries)
          e.key: [e.value.$1, _hex(e.value.$2)],
      },
      'passed': passed,
      'passing': [
        for (final (to, m) in _passing) [to, _hex(m)],
      ],
      'fdelivered': _setsJson(_fdelivered),
      'forwards': {
        for (final e in _forwards.entries)
          e.key: {
            for (final f in e.value.entries)
              f.key: [f.value.hash, f.value.day, f.value.id, f.value.serial],
          },
      },
      'fsettled': _setsJson(_fsettled),
      'fgone': _setsJson(_fgone),
      'fanswer': _fanswer,
      'fremovals': _setsJson(_fremovals),
      'facked': _setsJson(_facked),
      'frefused': _setsJson(_frefused),
      'fretried': _setsJson(_fretried),
      'after_acks': [
        for (final (a, b) in _afterAcks) [a, b],
      ],
      'app_acks': _appAcks,
      'shares': {
        for (final e in _shares.entries) e.key: [...e.value],
      },
      'answers': [
        for (final e in _answers.entries) [e.key.$1, e.key.$2, e.value],
      ],
      'stopped': [
        for (final (serial, id) in _stopped) [serial, id],
      ],
      'answered_records': [
        for (final e in _answeredRecords.entries)
          [e.key.$1, e.key.$2, e.value.id, e.value.version],
      ],
      'offer_texts': [
        for (final e in _offerTexts.entries) [e.key.$1, e.key.$2, e.value],
      ],
    }),
  );

  /// The device with the signing key [seed] whose state [snapshot] gave.
  static Future<SetDevice> fromSnapshot(
    Uint8List seed,
    Uint8List snapshot,
  ) async {
    final v = jsonDecode(utf8.decode(snapshot)) as Map<String, Object?>;
    if (v['format'] != 1) throw const FormatException('not a snapshot');
    final key = await ed25519.publicKeyOf(seed);
    final book = v['book']! as Map<String, Object?>;
    final device = SetDevice._(
      seed,
      key,
      _hex(key),
      const [],
      highest: v['highest']! as int,
      removed: _stringsOf(v['removed']),
      others: const [],
      gone: _stringsOf(v['gone']),
      refused: const [],
      relay: _stringsOf(v['relay']),
      offerIds: _stringsOf(v['offer_ids']),
      requestIds: _stringsOf(v['request_ids']),
      forwardIds: _stringsOf(v['forward_ids']),
      onDelete: OnDelete.values.byName(v['on_delete']! as String),
      onWithdraw: OnDelete.values.byName(v['on_withdraw']! as String),
      schemas: _textsOf(v['schemas']),
      descriptions: {
        for (final e in _entries(v['descriptions']))
          e.key: decodeDescription(_unhex(e.value! as String)),
      },
      knownSchemas: _textsOf(v['known_schemas']),
    );
    device
      ..siblings.addAll(_stringsOf(v['siblings']))
      .._others.addAll(_stringsOf(v['others']))
      .._book = (_Book(_stringsOf(book['refused']))
        ..senders.addAll([
          for (final s
              in (book['senders']! as List<Object?>).cast<List<Object?>>())
            _BookSender(s[0]! as int, _stringsOf(s[1]), _stringsOf(s[2])),
        ]))
      ..day = v['day']! as int
      .._serial = v['serial']! as int
      .._asked = v['asked'] as int?
      .._answered = v['answered']! as bool
      .._restored = v['restored']! as bool
      .._passing = [
        for (final p in (v['passing']! as List<Object?>).cast<List<Object?>>())
          (p[0]! as String, _unhex(p[1]! as String)),
      ]
      .._afterAcks = [
        for (final p
            in (v['after_acks']! as List<Object?>).cast<List<Object?>>())
          (p[0]! as String, p[1]! as String),
      ]
      .._appAcks = _acksOf(v['app_acks']);
    for (final e in _entries(v['records'])) {
      device.records[e.key] = _setRecordOf(e.value);
    }
    device._ids.addAll(_textsOf(v['ids']));
    for (final k in v['kept']! as List<Object?>) {
      final l = k! as List<Object?>;
      device._kept[(l[0]! as String, _refOf(l[1]))] = _siblingRecordOf(l[2]);
    }
    for (final s in v['senders']! as List<Object?>) {
      final sender = _otherSenderOf(s);
      device._senders[sender.serial] = sender;
    }
    for (final l in v['layers']! as List<Object?>) {
      final e = l! as List<Object?>;
      device._layers[_refOf(e[0])] = _setRecordOf(e[1]);
    }
    for (final f in v['forgotten']! as List<Object?>) {
      final l = f! as List<Object?>;
      device._forgotten.add((
        origin: l[0]! as String,
        current: _stringsOf(l[1]),
        removed: _stringsOf(l[2]),
      ));
    }
    device._introWaits.addAll([
      for (final w in v['intro_waits']! as List<Object?>) w! as int,
    ]);
    for (final e in v['later']! as List<Object?>) {
      final l = e! as List<Object?>;
      device._later[_refOf(l[0])] = (
        signer: l[1]! as String,
        id: l[2]! as String,
        version: l[3]! as int,
        kind: Kind.values.byName(l[4]! as String),
      );
    }
    for (final e in v['early']! as List<Object?>) {
      final l = e! as List<Object?>;
      device._early.add((
        raw: _unhex(l[0]! as String),
        signer: l[1]! as String,
        device: l[2]! as String,
        add: l[3]! as bool,
        sibling: l[4] as String?,
      ));
    }
    for (final e in _entries(v['offered'])) {
      device._offered[e.key] = _textsOf(e.value);
    }
    device._accepted.addAll(_setsOf(v['accepted']));
    device._declined.addAll(_setsOf(v['declined']));
    for (final e in _entries(v['pending'])) {
      device._pending[e.key] = {
        for (final p in _entries(e.value))
          p.key: (
            (p.value! as List<Object?>)[0]! as String,
            (p.value! as List<Object?>)[1]! as String,
          ),
      };
    }
    for (final e in _entries(v['sent'])) {
      device._sent[e.key] = {
        for (final s in e.value! as List<Object?>)
          for (final l in [s! as List<Object?>])
            (l[0]! as String, l[1]! as int): (
              {for (final p in l[2]! as List<Object?>) _partOf(p)},
              l[3]! as int,
              _refOf(l[4]),
            ),
      };
    }
    device._acks.addAll(_acksOf(v['acks']));
    for (final e in _entries(v['requests'])) {
      final l = e.value! as List<Object?>;
      device._requests[e.key] = (l[0]! as String, l[1]! as int);
    }
    for (final e in _entries(v['acted'])) {
      device._acted[e.key] = _textsOf(e.value);
    }
    for (final e in _entries(v['answering'])) {
      device._answering[e.key] = _textsOf(e.value);
    }
    for (final e in _entries(v['left'])) {
      device._left[e.key] = {
        for (final r in e.value! as List<Object?>) _refOf(r),
      };
    }
    for (final e in _entries(v['manifests'])) {
      final l = e.value! as List<Object?>;
      device.manifests[e.key] = (l[0]! as int, _unhex(l[1]! as String));
    }
    for (final e in _entries(v['passed'])) {
      device.passed[e.key] = {
        for (final p in _entries(e.value)) p.key: p.value! as int,
      };
    }
    device._fdelivered.addAll(_setsOf(v['fdelivered']));
    for (final e in _entries(v['forwards'])) {
      device._forwards[e.key] = {
        for (final f in _entries(e.value))
          for (final l in [f.value! as List<Object?>])
            f.key: (
              hash: l[0]! as String,
              day: l[1]! as int,
              id: l[2]! as String,
              serial: l[3]! as int,
            ),
      };
    }
    device._fsettled.addAll(_setsOf(v['fsettled']));
    device._fgone.addAll(_setsOf(v['fgone']));
    for (final e in _entries(v['fanswer'])) {
      device._fanswer[e.key] = e.value! as bool;
    }
    device._fremovals.addAll(_setsOf(v['fremovals']));
    device._facked.addAll(_setsOf(v['facked']));
    device._frefused.addAll(_setsOf(v['frefused']));
    device._fretried.addAll(_setsOf(v['fretried']));
    for (final e in _entries(v['shares'])) {
      device._shares[e.key] = {
        for (final s in e.value! as List<Object?>) s! as int,
      };
    }
    for (final a in v['answers']! as List<Object?>) {
      final l = a! as List<Object?>;
      device._answers[(l[0]! as int, l[1]! as String)] = l[2]! as String;
    }
    for (final s in v['stopped']! as List<Object?>) {
      final l = s! as List<Object?>;
      device._stopped.add((l[0]! as int, l[1] as String?));
    }
    for (final a in v['answered_records']! as List<Object?>) {
      final l = a! as List<Object?>;
      device._answeredRecords[(l[0]! as int, l[1]! as String)] = RecordRef(
        l[2]! as String,
        l[3]! as int,
      );
    }
    for (final t in v['offer_texts']! as List<Object?>) {
      final l = t! as List<Object?>;
      device._offerTexts[(l[0]! as String, l[1]! as String)] = l[2]! as String;
    }
    return device;
  }

  final Uint8List _seed;

  /// The device's own key.
  final Uint8List key;

  final String keyHex;

  /// The current keys of its set other than its own, as hexadecimal text.
  final List<String> siblings;

  /// The removed keys of its set.
  final Set<String> removed;

  final Set<String> _gone;

  final Set<String> _relay;

  _Book _book;

  final List<String> _others;

  /// The ids of the offers, requests and forwards it makes, in their order.
  final List<String> offerIds;

  final List<String> requestIds;

  final List<String> forwardIds;

  final OnDelete onDelete;

  final OnDelete onWithdraw;

  /// Schema texts by fingerprint that the device shows records with,
  /// besides those it holds.
  final Map<String, String> knownSchemas;

  /// Its highest stamp (sync.md, section 2.2).
  int highest;

  /// The day of the session, counted in whole days.
  int day = 0;

  final _Clock _clock = _Clock();

  /// The schema texts it holds, by fingerprint: its own and those kept with
  /// field states (section 7.3).
  final Map<String, String> _schemas;

  final Map<String, Description> _descriptions;

  final Map<String, Schema> _parsed = {};

  /// The records of the set, by key, and the id of each as text.
  final Map<String, SetRecord> records = {};

  final Map<String, String> _ids = {};

  final Map<(String, Ref), SiblingRecord> _kept = {};

  /// The known senders by serial.
  final Map<int, OtherSender> _senders = {};

  int _serial = 0;

  /// The owner's layers, by reference (section 21.1).
  final Map<Ref, SetRecord> _layers = {};

  final List<({String origin, List<String> current, List<String> removed})>
  _forgotten = [];

  final Set<int> _introWaits = {};

  final Map<Ref, ({String signer, String id, int version, Kind kind})> _later =
      {};

  final List<_Early> _early = [];

  // For each sibling: the offers it made (texts by fingerprint), the
  // device's own offers accepted, declined and open.
  final Map<String, Map<String, String>> _offered = {};
  final Map<String, Set<String>> _accepted = {};
  final Map<String, Set<String>> _declined = {};
  final Map<String, Map<String, (String, String)>> _pending = {};

  final Map<String, Map<(String, int), (Set<Object>, int, Ref)>> _sent = {};
  final Map<String, List<Map<String, Object?>>> _acks = {};
  final Map<String, (String, int)> _requests = {};
  int? _asked;
  bool _answered = false;
  bool _restored = false;
  final Map<String, Map<String, String>> _acted = {};
  final Map<String, Map<String, String>> _answering = {};
  final Map<String, Set<Ref>> _left = {};

  /// The kept `MANIFEST` of each sibling with its revision.
  final Map<String, (int, Uint8List)> manifests = {};

  /// The revisions passed on to each sibling, by the key the manifest is of.
  final Map<String, Map<String, int>> passed = {};

  List<(String, Uint8List)> _passing = [];

  // For each sibling, about the messages of other apps (section 20.2).
  final Map<String, Set<String>> _fdelivered = {};
  final Map<String, Map<String, _SentForward>> _forwards = {};
  final Map<String, Set<String>> _fsettled = {};
  final Map<String, Set<String>> _fgone = {};
  final Map<String, bool> _fanswer = {};
  final Map<String, Set<String>> _fremovals = {};
  final Map<String, Set<String>> _facked = {};
  final Map<String, Set<String>> _frefused = {};
  final Map<String, Set<String>> _fretried = {};
  List<(String, String)> _afterAcks = [];
  Map<String, List<Map<String, Object?>>> _appAcks = {};

  // What the app's own records hold (shares.md, sections 2.1 and 15.1).
  final Map<String, Set<int>> _shares = {};
  final Map<(int, String), String> _answers = {};
  final Set<(int, String?)> _stopped = {};
  final Map<(int, String), RecordRef> _answeredRecords = {};

  void _channel(String s) {
    _offered[s] = {};
    _accepted[s] = {};
    _declined[s] = {};
    _pending[s] = {};
    _sent[s] = {};
    _acks[s] = [];
    _acted[s] = {};
    _answering[s] = {};
    _left[s] = {};
    passed[s] = {};
    _forgetForwards(s);
  }

  void _forgetForwards(String s) {
    _fdelivered[s] = {};
    _forwards[s] = {};
    _fsettled[s] = {};
    _fgone[s] = {};
    _fanswer[s] = false;
    _fremovals[s] = {};
    _facked[s] = {};
    _frefused[s] = {};
    _fretried[s] = {};
  }

  // --- the clock ---

  /// The clock and the random parts of the stamps the device takes in the
  /// next step.
  void at(int nowMs, List<int> r) {
    _clock
      ..nowMs = nowMs
      ..r = [...r];
  }

  /// Whether the step left a random part undrawn.
  bool get partsLeft => _clock.r.isNotEmpty;

  /// The source of the random parts once those of [at] are drawn, drawing
  /// uniformly from 0 to 32,767 (section 2.2); none by default. Not
  /// persisted.
  int Function()? randomPart;

  /// The source of the ids of offers, requests and forwards once the given
  /// ones are used: a new UUID each time; none by default. Not persisted.
  String Function()? newId;

  /// Adds an id of [newId] to [ids] when it is empty.
  void _fill(List<String> ids) {
    final id = newId;
    if (ids.isEmpty && id != null) ids.add(id());
  }

  int _draw() {
    if (_clock.r.isEmpty) {
      final part = randomPart;
      if (part != null) return part();
      throw StateError('no random part for a stamp the device takes');
    }
    return _clock.r.removeAt(0);
  }

  // --- schemas (section 7.3) ---

  Schema _schemaOf(String text) => _parsed[text] ??= parseTypeSchema(text);

  /// The text of a schema the device holds, by its fingerprint.
  String? schemaText(String fp) {
    final own = _schemas[fp];
    if (own != null) return own;
    for (final s in siblings.toList()..sort()) {
      final text = _offered[s]![fp];
      if (text != null) return text;
    }
    return null;
  }

  void _keepSchemas(SyncState state) {
    for (final f in state.fields.values) {
      final fp = _hex(f.schema);
      final text = schemaText(fp);
      if (text != null) _schemas.putIfAbsent(fp, () => text);
    }
  }

  /// Holds the schema derived from the valid description [description] as
  /// one of its own writer schemas, with that description (section 7.3);
  /// a schema it holds stays as it is.
  void keepDescription(Description description) {
    final text = TypeDescription.of(description).schemaText;
    final fp = fingerprintOf(text);
    _schemas.putIfAbsent(fp, () => text);
    _descriptions.putIfAbsent(fp, () => description);
  }

  /// The descriptions it holds of its own writer schemas.
  Iterable<Description> get descriptions => _descriptions.values;

  /// The id of the record of the set [key] as it was first written, or
  /// null for a record the device does not hold.
  String? idOf(String key) => _ids[key];

  Description _descriptionOf(String fp) =>
      _descriptions[fp] ??
      (throw StateError('no description of the schema $fp to offer'));

  // --- senders, records and layers (sections 17.1 and 21.3) ---

  OtherSender _newSender(String key) {
    _serial++;
    _book.senders.add(_BookSender(_serial, [key]));
    return _senders[_serial] = OtherSender(_serial, key);
  }

  /// Makes the key [key] of another app, which the app accepted
  /// (`spec/keys.md`, section 3.2), a known sender of the device, if it is
  /// not one yet.
  void meet(String key) {
    if (_senderOf(key) == null) _newSender(key);
  }

  /// Drops the acknowledgements the device owes other apps: an app that
  /// answers other apps itself sends its own.
  void dropAppAcks() => _appAcks = {};

  /// Takes the acknowledgements the device owes other apps, by the key that
  /// sent the message: the later ones of section 22.3 among them.
  Map<String, List<Map<String, Object?>>> takeAppAcks() {
    final acks = _appAcks;
    _appAcks = {};
    return acks;
  }

  OtherSender? _senderOf(String key) {
    final known = _book.senderOf(key);
    return known == null ? null : _senders[known.serial];
  }

  _BookSender _keys(OtherSender sender) =>
      _book.senders.firstWhere((k) => k.serial == sender.serial);

  List<OtherSender> _ordered() =>
      _senders.values.toList()..sort((a, b) => a.first.compareTo(b.first));

  List<Ref> _refs() {
    final layers = _layers.keys.toList()
      ..sort((a, b) {
        final c = _senders[a.serial]!.first.compareTo(
          _senders[b.serial]!.first,
        );
        return c != 0 ? c : a.key.compareTo(b.key);
      });
    return [
      for (final k in records.keys.toList()..sort()) (serial: 0, key: k),
      ...layers,
    ];
  }

  SetRecord? _held(Ref ref) =>
      ref.serial == 0 ? records[ref.key] : _layers[ref];

  String _idOf(Ref ref) =>
      ref.serial == 0 ? _ids[ref.key]! : _senders[ref.serial]!.ids[ref.key]!;

  String? _textOf(Ref ref, String fp) =>
      ref.serial == 0 ? schemaText(fp) : _senders[ref.serial]!.schemas[fp];

  Set<String> _keptHashes() => {
    for (final sender in _senders.values)
      for (final (m, _) in sender.kept()) shaOf(m),
  };

  SiblingRecord _keptOf(String sibling, Ref ref) =>
      _kept[(sibling, ref)] ??= SiblingRecord();

  /// Takes a record the device holds when the session begins, with what it
  /// keeps for each sibling: whether the record is known to it, the names
  /// of the field states delivered to it, and whether the removal is.
  void hold(
    String id,
    SetRecord held, [
    Map<String, ({bool known, List<String> delivered, bool removal})> siblings =
        const {},
  ]) {
    final key = uuidKey(id)!;
    records[key] = held;
    _ids[key] = id;
    for (final MapEntry(key: sibling, value: s) in siblings.entries) {
      final parts = <Object>{
        for (final name in s.delivered) (name, held.state.fields[name]!),
        if (s.removal) held.state.removal!,
      };
      _kept[(sibling, (serial: 0, key: key))] = SiblingRecord(
        known: s.known,
        delivered: parts,
        want: !s.known || !_sameParts(parts, partsOf(held.state)),
      );
    }
  }

  static bool _sameParts(Set<Object> a, Set<Object> b) =>
      a.length == b.length && a.containsAll(b);

  _Content? _content(SetRecord held, SiblingRecord kept) {
    final state = held.state;
    final fields = <NamedField>{
      for (final e in state.fields.entries) (e.key, e.value),
    };
    final whole = !held.incomplete;
    if (!kept.known) return _Content(whole, state.removal, fields, state.keep);
    final due = {
      for (final p in fields)
        if (!kept.delivered.contains(p)) p,
    };
    var removal = state.removal;
    var keep = state.keep;
    if (removal != null && kept.delivered.contains(removal)) removal = null;
    if (keep != null && kept.delivered.contains(keep)) keep = null;
    if (due.isEmpty && removal == null && keep == null) return null;
    return _Content(due.length == fields.length && whole, removal, due, keep);
  }

  // --- messages ---

  static final Map<String, AvroCodec> _codecs = {};

  Future<Uint8List> _message(
    Kind kind,
    RecordRef? record,
    Map<String, Object?> body,
  ) async {
    final name = kind.bodySchema!;
    final codec = _codecs[name] ??= AvroCodec(writer: axtRawSchema(name));
    final unsigned = encodeMessage(
      Envelope(
        kind: kind,
        sender: key,
        record: record,
        body: codec.encodeSingleObject(body),
        signature: Uint8List(64),
      ),
    );
    final signature = await ed25519.sign(
      _seed,
      signedBytesOfLiveMessage(unsigned),
    );
    return unsigned..setAll(unsigned.length - 64, signature);
  }

  Future<Uint8List> _offer(String sibling, String fp, int count) async {
    _fill(offerIds);
    final offerId = offerIds.isEmpty
        ? throw StateError('no id for an offer')
        : offerIds.removeAt(0);
    _pending[sibling]![uuidKey(offerId)!] = (
      fp,
      recordName(_schemaOf(_textFor(sibling, fp)))!,
    );
    return _message(Kind.offer, null, {
      'to': _unhex(sibling),
      'offer_id': offerId,
      'types': [
        {'description': _descriptionOf(fp), 'count': count},
      ],
    });
  }

  String _textFor(String sibling, String fp) =>
      _offerTexts[(sibling, fp)] ?? schemaText(fp)!;

  final Map<(String, String), String> _offerTexts = {};

  static Map<String, Object?> _requestEntry(String id, String outcome) => {
    'id': id,
    'version': 1,
    'outcome': outcome,
    'receiver_version': 1,
    'kept_fields': <String>[],
  };

  Map<String, Object?> _changeDatum(
    String sibling,
    SetRecord held,
    _Content content,
    int stamp,
    String? origin,
  ) {
    final r = content.removal;
    final k = content.keep;
    return {
      'to': _unhex(sibling),
      'origin': origin == null ? null : _unhex(origin),
      'type': held.type,
      'state': stamp,
      'whole': content.whole,
      'removal': r == null
          ? null
          : {'stamp': r.stamp, 'device': r.device, 'stands': r.stands},
      'keep': k == null
          ? null
          : {
              'stamp': k.stamp,
              'device': k.device,
              'version': k.version,
              'given_up': k.givenUp,
            },
      'fields': [
        for (final e in held.state.fields.entries)
          if (content.fields.contains((e.key, e.value)))
            {
              'name': e.key,
              'schema': e.value.schema,
              'value': e.value.value,
              'stamp': e.value.stamp,
              'device': e.value.device,
            },
      ],
    };
  }

  /// `record.version` of a `CHANGE`: the highest stamp in it (section 8.1).
  static int _changeVersion(Map<String, Object?> d) {
    var top = d['state']! as int;
    for (final f
        in (d['fields']! as List<Object?>).cast<Map<String, Object?>>()) {
      final stamp = f['stamp']! as int;
      if (stamp > top) top = stamp;
    }
    for (final part in ['removal', 'keep']) {
      final p = d[part] as Map<String, Object?>?;
      if (p != null && (p['stamp']! as int) > top) top = p['stamp']! as int;
    }
    return top;
  }

  // --- sending (sections 7.2, 10.2, 10.3 and 11.2) ---

  Future<List<Uint8List>> _sendDue() async {
    final out = <Uint8List>[];
    while (true) {
      final sent = await _sendOnce();
      out.addAll(sent);
      if (sent.isEmpty) return out;
    }
  }

  Future<List<Uint8List>> _sendOnce() async {
    final out = <Uint8List>[];
    for (final sibling in siblings.toList()..sort()) {
      final lacking = <String, int>{};
      final left = _left[sibling]!;
      out.addAll(await _forwardDue(sibling));
      for (final ref in _refs()) {
        final held = _held(ref)!;
        final kept = _keptOf(sibling, ref);
        if (_requests.containsKey(sibling) && !left.contains(ref)) continue;
        var stamp = held.state.stateStamp;
        if (kept._settled != null && kept._settled != stamp) {
          kept
            ..want = true
            .._settled = null;
        }
        if (!kept.want || kept._waiting) continue;
        final content = stamp == null || (kept._barred && held.incomplete)
            ? null
            : _content(held, kept);
        if (content == null || stamp == null) {
          left.remove(ref);
          kept.want = kept.want && (held.incomplete || stamp == null);
          continue;
        }
        final named = {for (final (_, f) in content.fields) _hex(f.schema)};
        if (named.any(_declined[sibling]!.contains)) continue;
        final missing = named.difference(_accepted[sibling]!);
        if (missing.isNotEmpty) {
          for (final fp in missing) {
            _offerTexts[(sibling, fp)] ??= _textOf(ref, fp)!;
            lacking[fp] = (lacking[fp] ?? 0) + 1;
          }
          continue;
        }
        final last = kept._last;
        final differs =
            last != null && last.$1 == stamp && !last.$2.same(content);
        if (differs || kept._fresh || held.restored) {
          final fresh = nextStamp(_clock.nowMs, highest, _draw());
          if (fresh == null) {
            left.remove(ref);
            continue;
          }
          highest = stamp = fresh;
          held
            ..state = held.state.withStateStamp(fresh)
            ..toPass = keptToPass(held.toPass, fresh);
        }
        final origin = ref.serial == 0 ? null : _senders[ref.serial]!.first;
        final datum = _changeDatum(sibling, held, content, stamp, origin);
        final version = _changeVersion(datum);
        final m = await _message(
          Kind.change,
          RecordRef(_idOf(ref), version),
          datum,
        );
        if (m.length > maxMessageBytes) {
          left.remove(ref);
          continue;
        }
        final name = (ref.key, version);
        kept
          .._last = (stamp, content)
          .._flight = name
          ..want = false
          .._fresh = false;
        held.restored = false;
        _sent[sibling]![name] = (content.marks, day, ref);
        left.remove(ref);
        out.add(m);
      }
      for (final fp in lacking.keys.toList()..sort()) {
        if (_pending[sibling]!.values.any((p) => p.$1 == fp)) continue;
        out.add(await _offer(sibling, fp, lacking[fp]!));
      }
      if (_answering[sibling]!.isNotEmpty && left.isEmpty) {
        // The end of the answer: the request is acknowledged after its last
        // CHANGE (section 11.2).
        for (final MapEntry(key: request, value: id)
            in _answering[sibling]!.entries) {
          _acks[sibling]!.add(_requestEntry(id, 'APPLIED'));
          _acted[sibling]![request] = 'answered';
        }
        _answering[sibling]!.clear();
      }
    }
    return out;
  }

  void _dueFor(Ref ref, Set<Object> parts, {String? but}) {
    for (final sibling in siblings) {
      final kept = _keptOf(sibling, ref);
      if (sibling != but && !kept.delivered.containsAll(parts)) {
        kept.want = true;
      }
    }
  }

  // --- forwarding (section 20) ---

  Future<List<Uint8List>> _forwardDue(String sibling) async {
    if (_requests.containsKey(sibling) && !_fanswer[sibling]!) return [];
    _fanswer[sibling] = false;
    final out = <Uint8List>[];
    for (final sender in _ordered()) {
      for (final (raw, text) in sender.kept()) {
        final h = shaOf(raw);
        if (_fdelivered[sibling]!.contains(h) ||
            _fsettled[sibling]!.contains(h) ||
            _fgone[sibling]!.contains(h)) {
          continue;
        }
        if (decodeMessage(raw).kind == Kind.proposal &&
            await _offerFirst(sibling, raw, out)) {
          continue;
        }
        final again = [
          for (final f in _forwards[sibling]!.values)
            if (f.hash == h) f,
        ];
        final String fid;
        if (again.isEmpty) _fill(forwardIds);
        if (again.isNotEmpty) {
          fid = again.first.id;
        } else if (forwardIds.isEmpty) {
          throw StateError('no id for a forward');
        } else {
          fid = forwardIds.first;
        }
        final m = await _message(Kind.forward, RecordRef(fid, 1), {
          'to': _unhex(sibling),
          'message': raw,
          'schema': text,
        });
        if (m.length > maxMessageBytes) continue;
        if (again.isEmpty) forwardIds.removeAt(0);
        _forwards[sibling]![uuidKey(fid) ?? ''] = (
          hash: h,
          day: day,
          id: fid,
          serial: sender.serial,
        );
        _fgone[sibling]!.add(h);
        out.add(m);
      }
    }
    return out;
  }

  Future<bool> _offerFirst(
    String sibling,
    Uint8List raw,
    List<Uint8List> out,
  ) async {
    final d = _proposalBody(raw);
    var waits = false;
    final fps = <String>{
      for (final f
          in (d['fields']! as List<Object?>).cast<Map<String, Object?>>())
        _hex(f['schema']! as Uint8List),
    };
    for (final fp in fps) {
      final text = _schemas[fp];
      if (text == null ||
          _accepted[sibling]!.contains(fp) ||
          _declined[sibling]!.contains(fp)) {
        continue;
      }
      waits = true;
      if (_pending[sibling]!.values.any((p) => p.$1 == fp)) continue;
      _offerTexts[(sibling, fp)] = text;
      out.add(await _offer(sibling, fp, 0));
    }
    return waits;
  }

  static Map<String, Object?> _proposalBody(Uint8List raw) =>
      decodeBody(Kind.proposal, decodeMessage(raw).body)!
          as Map<String, Object?>;

  void _undeliver(String sibling, Uint8List raw) {
    final h = shaOf(raw);
    _fdelivered[sibling]!.remove(h);
    _fsettled[sibling]!.remove(h);
    _fgone[sibling]!.remove(h);
  }

  // --- what its user does (section 3.5) ---

  /// The user changes the record [id] of [type] with [action] and [values],
  /// written with the schema [schema]: whether the device makes the change
  /// and what it sends.
  Future<(bool, List<Uint8List>)> userChange(
    String id,
    String type,
    ChangeAction action,
    Map<String, Uint8List> values,
    Uint8List schema,
  ) async {
    final key = uuidKey(id)!;
    final held = records[key];
    final done = change(
      held?.state,
      device: this.key,
      action: action,
      values: values,
      schema: schema,
      nowMs: _clock.nowMs,
      nowMsState: _clock.nowMs,
      highest: highest,
      r: (_draw(), _draw()),
      toPass: held?.toPass,
    );
    if (!done.made) return (false, <Uint8List>[]);
    final before = held == null ? <Object>{} : partsOf(held.state);
    final record = held ?? (records[key] = SetRecord(type, done.state!));
    _ids[key] = id;
    record
      ..state = done.state!
      ..toPass = done.toPass;
    highest = done.highest;
    _dueFor((serial: 0, key: key), partsOf(done.state!).difference(before));
    return (true, await _sendDue());
  }

  /// A `STALE` of another app for the record [id] of the set, with that
  /// app's [receiverVersion] (section 5.3): a device with siblings keeps the
  /// version to pass until it has merged with them; a lone device takes a
  /// new state stamp above it at once, under which the record goes again.
  void staleOf(String id, int receiverVersion) {
    final held = records[uuidKey(id) ?? ''];
    if (held == null) return;
    final done = stale(
      receiverVersion: receiverVersion,
      stateStamp: held.state.stateStamp,
      siblingStamp: held.siblingStamp,
      toPass: held.toPass,
      counted: false,
      sibling: siblings.isNotEmpty,
      maySend: !heldBack(held),
      nowMs: _clock.nowMs,
      highest: highest,
      r: _draw(),
    );
    highest = done.highest;
    held.toPass = done.toPass;
    if (done.resend case final stamp?) {
      held.state = held.state.withStateStamp(stamp);
    }
  }

  /// Takes a state stamp above the version to pass of each record that
  /// keeps one, once the device has merged with its siblings (section
  /// 5.3); gives what it sends them.
  Future<List<Uint8List>> passVersions() async {
    for (final MapEntry(:key, value: held) in records.entries) {
      final toPass = held.toPass;
      if (toPass == null) continue;
      final done = passVersion(
        stateStamp: held.state.stateStamp ?? 0,
        toPass: toPass,
        maySend: !heldBack(held),
        nowMs: _clock.nowMs,
        highest: highest,
        r: _draw(),
      );
      highest = done.highest;
      held.toPass = done.toPass;
      if (done.resend case final stamp?) {
        held.state = held.state.withStateStamp(stamp);
        _dueFor((serial: 0, key: key), partsOf(held.state));
      }
    }
    return _sendDue();
  }

  // --- requests (section 11.3) ---

  Future<List<Uint8List>> _ask(String sibling) async {
    if (_requests.containsKey(sibling)) return [];
    _fill(requestIds);
    if (requestIds.isEmpty) throw StateError('no id for a request');
    if (_requests.isEmpty) {
      _asked = day;
      _answered = false;
    }
    _requests[sibling] = (requestIds.removeAt(0), day);
    return [await _resync(sibling)];
  }

  Future<Uint8List> _resync(String sibling) {
    final id = _requests[sibling]!.$1;
    _requests[sibling] = (id, day);
    return _message(Kind.resync, RecordRef(id, 1), {'to': _unhex(sibling)});
  }

  // --- manifests (section 13.2) ---

  void _passOn() {
    for (final to in siblings.toList()..sort()) {
      for (final of in manifests.keys.toList()..sort()) {
        final (revision, m) = manifests[of]!;
        if (of != to && siblings.contains(of) && passed[to]![of] != revision) {
          passed[to]![of] = revision;
          _passing.add((to, m));
        }
      }
    }
  }

  /// The manifests the device passed on since this was last asked, each with
  /// the sibling it is for.
  List<(String, Uint8List)> takePassed() {
    final out = _passing;
    _passing = [];
    return out;
  }

  Future<void> _manifest(
    String sender,
    Uint8List m,
    Uint8List body,
    String connection,
  ) async {
    if (!siblings.contains(sender)) return;
    final Map<String, Object?> manifest;
    try {
      manifest = await checkManifest(body, 1);
    } on AxtException {
      return;
    }
    final revision = manifest['revision']! as int;
    final own = connection == sender && !_relay.contains(sender);
    final kept = manifests[sender]?.$1 ?? 0;
    if (own ? revision == kept : revision <= kept) return;
    manifests[sender] = (revision, m);
    if (passed.containsKey(connection) && connection != sender) {
      passed[connection]![sender] = revision;
    }
    _passOn();
  }

  // --- its siblings (section 12) ---

  /// A device has joined the set and has a channel to this one (section
  /// 12.3).
  Future<List<Uint8List>> add(String sibling) async {
    siblings.add(sibling);
    _channel(sibling);
    var asked = <Uint8List>[];
    if (_restored) {
      _unknownAge();
      asked = await _ask(sibling);
    }
    _passOn();
    return [...asked, ...await _sendDue()];
  }

  /// The device applies the removal of a sibling (sections 12.2 and 23.2):
  /// the origins of the known senders to which it sends its chain and its
  /// `MANIFEST` now, sorted.
  List<String> remove(String sibling, {bool move = false}) {
    siblings.remove(sibling);
    removed.add(sibling);
    _relay.remove(sibling);
    for (final table in <Map<String, Object?>>[
      _offered,
      _pending,
      _accepted,
      _declined,
      _sent,
      _acks,
      _acted,
      _answering,
      _left,
      passed,
      _fdelivered,
      _fsettled,
      _fgone,
      _forwards,
      _fremovals,
      _facked,
      _frefused,
      _fretried,
      _fanswer,
    ]) {
      table.remove(sibling);
    }
    _requests.remove(sibling);
    manifests.remove(sibling);
    for (final p in passed.values) {
      p.remove(sibling);
    }
    _kept.removeWhere((k, _) => k.$1 == sibling);
    final now = <String>[];
    for (final serial in _senders.keys.toList()..sort()) {
      final s = _senders[serial]!;
      final only =
          s.knownBy != null &&
          s.knownBy!.length == 1 &&
          s.knownBy!.contains(sibling);
      if (only && !move) {
        _introWaits.add(serial);
      } else {
        now.add(s.first);
      }
    }
    return now..sort();
  }

  /// The user has kept the senders known only by forwards of a removed
  /// sibling that it did not forget: their origins (section 17.2).
  List<String> sendersKept() {
    final held = {..._introWaits};
    _introWaits.clear();
    return [
      for (final n in held)
        if (_senders.containsKey(n)) _senders[n]!.first,
    ]..sort();
  }

  /// The live connection to a sibling ended and a new one stands (sections
  /// 7.2, 10.3 and 11.3).
  Future<List<Uint8List>> reconnect(String sibling) async {
    _offered[sibling] = {};
    _pending[sibling] = {};
    _accepted[sibling] = {};
    _declined[sibling] = {};
    for (final MapEntry(key: (s, _), value: kept) in _kept.entries) {
      if (s == sibling &&
          kept._flight != null &&
          _sent[sibling]!.containsKey(kept._flight)) {
        kept.want = true;
      }
    }
    _fgone[sibling] = {};
    final first = _requests.containsKey(sibling)
        ? [await _resync(sibling)]
        : <Uint8List>[];
    return [...first, ...await _sendDue()];
  }

  /// The device restored its data from a backup (sections 12.1 and 23.1).
  Future<List<Uint8List>> restore(
    int highest,
    List<(String, SetRecord)> backup, {
    Map<String, List<String>> acted = const {},
    List<Object?> senders = const [],
    List<String> refused = const [],
    required Uint8List Function(Object?) bytesOf,
  }) async {
    this.highest = highest;
    records.clear();
    _ids.clear();
    _kept.clear();
    _requests.clear();
    _asked = null;
    _restored = true;
    _book = _Book([...refused, ...(_gone.toList()..sort())]);
    _senders.clear();
    _serial = 0;
    _layers.clear();
    _early.clear();
    _appAcks = {};
    _later.clear();
    for (final other in _others) {
      _newSender(other);
    }
    for (final s in siblings) {
      _forgetForwards(s);
    }
    for (final s in senders) {
      know(s! as Map<String, Object?>, bytesOf);
    }
    for (final layer in _layers.values) {
      layer
        ..restored = true
        ..unstamped = {
          for (final e in layer.state.fields.entries)
            if (e.value.stamp == 0) e.key: e.value,
        };
    }
    for (final s in siblings) {
      _acted[s] = {
        for (final id in acted[s] ?? const <String>[])
          uuidKey(id) ?? '': 'acknowledged',
      };
      _offered[s] = {};
      _pending[s] = {};
      _sent[s] = {};
      _accepted[s] = {};
      _declined[s] = {};
      _acks[s] = [];
      _answering[s] = {};
      _left[s] = {};
    }
    for (final (id, held) in backup) {
      held
        ..restored = true
        ..unstamped = {
          for (final e in held.state.fields.entries)
            if (e.value.stamp == 0) e.key: e.value,
        };
      hold(id, held);
    }
    if (siblings.isNotEmpty) _unknownAge();
    final out = <Uint8List>[];
    for (final s in siblings.toList()..sort()) {
      out.addAll(await _ask(s));
    }
    return [...out, ...await _sendDue()];
  }

  void _unknownAge() {
    for (final ref in _refs()) {
      final held = _held(ref)!;
      final fields = {...held.state.fields};
      for (final MapEntry(key: name, value: f) in held.unstamped.entries) {
        if (fields[name] == f) {
          fields[name] = FieldState(f.value, f.schema, -1, f.device);
        }
      }
      held.unstamped = {};
      final changed = fields.entries.any(
        (e) => held.state.fields[e.key] != e.value,
      );
      if (changed) {
        held.state = SyncState(
          fields,
          removal: held.state.removal,
          stateStamp: held.state.stateStamp,
          keep: held.state.keep,
        );
        _dueFor(ref, partsOf(held.state));
      }
    }
  }

  /// [n] days pass in which nothing reaches the device (sections 10.1, 10.3
  /// and 11.3).
  Future<List<Uint8List>> days(int n) async {
    day += n;
    for (final s in siblings) {
      _sent[s]!.removeWhere((_, v) => day - v.$2 > keepDays);
      _forwards[s]!.removeWhere((_, f) => day - f.day > keepDays);
    }
    final out = <Uint8List>[];
    for (final s in siblings.where(_relay.contains).toList()..sort()) {
      final request = _requests[s];
      if (request != null && day - request.$2 >= holdingDays) {
        out.add(await _resync(s));
      }
      for (final f in _forwards[s]!.values) {
        if (day - f.day >= holdingDays) _fgone[s]!.remove(f.hash);
      }
      for (final MapEntry(key: (sibling, _), value: kept) in _kept.entries) {
        final flight = kept._flight;
        if (sibling == s && flight != null) {
          final sent = _sent[s]![flight];
          if (sent != null && day - sent.$2 >= holdingDays) kept.want = true;
        }
      }
    }
    return [...out, ...await _sendDue()];
  }

  /// The acknowledgements the device owes, one `ACK` of up to 4,096 entries
  /// at a time, none with an id and version twice (section 9.1).
  Future<List<Uint8List>> flushAcks() async {
    final out = <Uint8List>[];
    for (final s in _acks.keys.toList()..sort()) {
      final entries = _acks[s]!;
      _acks[s] = [];
      for (final MapEntry(:key, :value) in _acted[s]!.entries.toList()) {
        if (value == 'answered') _acted[s]![key] = 'acknowledged';
      }
      for (final batch in _batches(entries)) {
        out.add(
          await _message(Kind.ack, null, {'to': _unhex(s), 'records': batch}),
        );
      }
    }
    for (final app in _appAcks.keys.toList()..sort()) {
      for (final batch in _batches(_appAcks[app]!)) {
        out.add(
          await _message(Kind.ack, null, {'to': _unhex(app), 'records': batch}),
        );
      }
    }
    _appAcks = {};
    final later = _afterAcks;
    _afterAcks = [];
    for (final (sibling, key) in later) {
      if (siblings.contains(sibling)) _refusedAgain(sibling, key);
    }
    return [...out, if (later.isNotEmpty) ...await _sendDue()];
  }

  List<List<Map<String, Object?>>> _batches(
    List<Map<String, Object?>> entries,
  ) {
    final out = <List<Map<String, Object?>>>[];
    var rest = entries;
    while (rest.isNotEmpty) {
      final batch = <Map<String, Object?>>[];
      final next = <Map<String, Object?>>[];
      final met = <(String?, int)>{};
      for (final e in rest) {
        final name = (uuidKey(e['id']! as String), e['version']! as int);
        if (met.contains(name) || batch.length == _maxAckRecords) {
          next.add(e);
        } else {
          met.add(name);
          batch.add(e);
        }
      }
      out.add(batch);
      rest = next;
    }
    return out;
  }

  // --- a file of the device's own set (section 13.4) ---

  /// A record message of a file whose sender is the device's own set, with
  /// the writer schema [schemaText] of the file: whether the device takes
  /// the record, and what it sends.
  Future<(bool, List<Uint8List>)> fileRecord(Uint8List m, String text) async {
    final envelope = decodeMessage(m);
    final record = envelope.record;
    if (envelope.kind != Kind.data) return (false, <Uint8List>[]);
    final key = uuidKey(record!.id);
    if (key == null || record.version < 1 || records.containsKey(key)) {
      return (false, <Uint8List>[]);
    }
    final schema = _schemaOf(text) as RecordSchema;
    final fp = fingerprintOf(text);
    final Map<String, Uint8List> values;
    try {
      values = _recordValues(schema, fp, envelope.body);
    } on _Reject {
      return (false, <Uint8List>[]);
    }
    final fields = {
      for (final e in recordParts(schema, values).entries)
        e.key: FieldState(e.value, _unhex(fp), -1, envelope.sender),
    };
    final done = deviceMerge(
      null,
      SyncState(fields, stateStamp: record.version),
      nowMs: _clock.nowMs,
      highest: highest,
      r: _draw(),
    );
    records[key] = SetRecord(
      schema.fullName,
      done.state,
      siblingStamp: done.siblingStamp,
    );
    _ids[key] = record.id;
    highest = done.highest;
    _schemas.putIfAbsent(fp, () => text);
    return (true, await _sendDue());
  }

  /// The bytes of each top-level field in the body of a `DATA` written with
  /// [schema]; rejects with `UNDECODABLE` or `VALUE_INVALID` a body that
  /// fails step 8 or 9 of protocol.md, section 6.2 (section 19.5).
  Map<String, Uint8List> _recordValues(
    RecordSchema schema,
    String fp,
    Uint8List body,
  ) {
    if (body.length < 10 ||
        body[0] != 0xc3 ||
        body[1] != 0x01 ||
        _hex(Uint8List.sublistView(body, 2, 10)) != fp) {
      throw _Reject('UNDECODABLE');
    }
    try {
      decodeRecord(schema, null, body);
    } on AxtException catch (e) {
      throw _Reject(
        e.code == ErrorCode.valueInvalid ? 'VALUE_INVALID' : 'UNDECODABLE',
        field: e.field,
      );
    }
    return fieldBytes(schema, Uint8List.sublistView(body, 10));
  }

  // --- receiving ---

  /// One message that reaches the device in the connection or from the
  /// mailbox of [connection], or of its sender: the outcome of a `CHANGE` or
  /// a `FORWARD` processed to one, and the messages the device sends,
  /// without the acknowledgements, which wait for [flushAcks].
  Future<(String?, List<Uint8List>)> receive(
    Uint8List m, [
    String? connection,
  ]) async {
    try {
      return await _receive(m, connection);
    } on _Reject catch (e) {
      final more = e.removedKey ? await _sendDue() : <Uint8List>[];
      return (null, [if (e.report) await _report(e, m), ...more]);
    }
  }

  Future<Uint8List> _report(_Reject e, Uint8List m) {
    final envelope = decodeMessage(m);
    final rec = envelope.record;
    return _message(Kind.error, null, {
      'to': envelope.sender,
      'code': e.code,
      'message_hash': Uint8List.fromList(crypto.sha256.convert(m).bytes),
      'record': rec == null || utf8.encode(rec.id).length > _maxErrorRecordId
          ? null
          : {'id': rec.id, 'version': rec.version},
      'fingerprint': e.fingerprint,
      'field': e.field,
      'detail': '',
    });
  }

  Future<(String?, List<Uint8List>)> _receive(
    Uint8List m,
    String? connection,
  ) async {
    final Envelope envelope;
    try {
      envelope = decodeMessage(m);
    } on AxtException catch (e) {
      throw _Reject(e.code.code, report: false);
    }
    if (!await verifyLiveMessage(m, envelope.sender)) {
      throw _Reject('SIGNATURE_INVALID', report: false);
    }
    final sender = _hex(envelope.sender);
    final kind = envelope.kind;
    final rec = envelope.record;
    if (kind == Kind.manifest) {
      await _manifest(sender, m, envelope.body, connection ?? sender);
      return (null, <Uint8List>[]);
    }
    final ofOther = _book.keyState(sender);
    final needs =
        kind == Kind.change ||
        kind == Kind.resync ||
        kind == Kind.forward ||
        _withRecord.contains(kind);
    if ((rec == null) == needs) {
      throw _Reject(
        'INVALID_MESSAGE',
        report: siblings.contains(sender) || ofOther == 'current',
      );
    }
    if (sender == keyHex) return (null, <Uint8List>[]);
    if (removed.contains(sender) ||
        ofOther == 'removed' ||
        ofOther == 'refused') {
      return (null, <Uint8List>[]);
    }
    if (!siblings.contains(sender)) {
      if (ofOther == 'current') throw _Reject('INVALID_MESSAGE');
      return (null, <Uint8List>[]);
    }
    if (kind == Kind.withdraw) {
      final body = _body(kind, envelope.body);
      if (_hex(body['to']! as Uint8List) != keyHex) {
        return (null, <Uint8List>[]);
      }
    }
    if (_recordMessages.contains(kind)) {
      _recordOfSibling(sender, kind, rec!, envelope.body);
    }
    if (kind == Kind.proposal || kind == Kind.proposalReply) {
      return _proposalOfSibling(kind, rec!, envelope.body);
    }
    final d = _body(kind, envelope.body);
    if (_hex(d['to']! as Uint8List) != keyHex) return (null, <Uint8List>[]);
    switch (kind) {
      case Kind.change:
        return _change(sender, rec!, d);
      case Kind.forward:
        return _forward(sender, rec!, d);
      case Kind.resync:
        return (null, await _request(sender, rec!));
      case Kind.ack:
        return (null, await _ack(sender, d));
      case Kind.error:
        return (null, await _error(sender, d));
      case Kind.offer:
        return (null, await _offerOf(sender, d));
      default:
        // ACCEPT and DECLINE; the other kinds return above, and those of
        // another kind than a sibling sends end at the sender's table.
        return (null, await _answer(sender, d));
    }
  }

  static Map<String, Object?> _body(Kind kind, Uint8List body) {
    try {
      return decodeBody(kind, body)! as Map<String, Object?>;
    } on AxtException {
      throw _Reject('INVALID_MESSAGE');
    }
  }

  /// A `DATA`, a `DELETE` or a `WITHDRAW` of a sibling: no accepted offer
  /// between siblings is one for a record message (section 7.2).
  Never _recordOfSibling(
    String sender,
    Kind kind,
    RecordRef rec,
    Uint8List body,
  ) {
    if (uuidKey(rec.id) == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    if (kind == Kind.data) {
      final single = body.length >= 10 && body[0] == 0xc3 && body[1] == 0x01;
      final fp = single ? _hex(Uint8List.sublistView(body, 2, 10)) : null;
      if (fp == null || !_offered[sender]!.containsKey(fp)) {
        throw _Reject(
          'SCHEMA_UNKNOWN',
          fingerprint: body.length >= 10
              ? Uint8List.fromList(body.sublist(2, 10))
              : null,
        );
      }
    }
    throw _Reject('NOT_ACCEPTED');
  }

  /// A `PROPOSAL` of a sibling, which is no receiver, or a `PROPOSAL_REPLY`
  /// of one, which names no proposal of the device (shares.md, sections
  /// 13.3 and 14.2).
  (String?, List<Uint8List>) _proposalOfSibling(
    Kind kind,
    RecordRef rec,
    Uint8List body,
  ) {
    final d = _body(kind, body);
    if (_hex(d['to']! as Uint8List) != keyHex || kind == Kind.proposalReply) {
      return (null, <Uint8List>[]);
    }
    if (uuidKey(rec.id) == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    if (_proposalProblem(d)) throw _Reject('INVALID_MESSAGE');
    throw _Reject('PROPOSALS_NOT_TAKEN');
  }

  static bool _proposalProblem(Map<String, Object?> d) {
    if (uuidKey(d['proposal_id']! as String) == null) return true;
    final fields = (d['fields']! as List<Object?>).cast<Map<String, Object?>>();
    if (fields.isEmpty || fields.length > _maxProposalFields) return true;
    final names = [for (final f in fields) f['name']! as String];
    if (names.any((n) {
      final length = utf8.encode(n).length;
      return length < 1 || length > _maxProposalName;
    })) {
      return true;
    }
    return names.toSet().length != names.length;
  }

  static bool _changeProblem(Map<String, Object?> d, int version) {
    final type = d['type']! as String;
    if (!_fullName.hasMatch(type) ||
        utf8.encode(type).length > _maxChangeType) {
      return true;
    }
    if ((d['state']! as int) < 1) return true;
    final removal = d['removal'] as Map<String, Object?>?;
    final keep = d['keep'] as Map<String, Object?>?;
    if (removal != null && (removal['stamp']! as int) < 1) return true;
    if (keep != null && d['origin'] == null) return true;
    if (keep != null &&
        ((keep['stamp']! as int) < 1 || (keep['version']! as int) < 1)) {
      return true;
    }
    final fields = (d['fields']! as List<Object?>).cast<Map<String, Object?>>();
    if (fields.length > _maxChangeFields) return true;
    final names = [for (final f in fields) f['name']! as String];
    if (names.any((n) {
      final length = utf8.encode(n).length;
      return length < 1 || length > _maxChangeName;
    })) {
      return true;
    }
    if (names.toSet().length != names.length) return true;
    if (d['origin'] == null && fields.any((f) => f['value'] == null)) {
      return true;
    }
    if (fields.any((f) => (f['stamp']! as int) < -1)) return true;
    if (!(d['whole']! as bool) &&
        fields.isEmpty &&
        removal == null &&
        keep == null) {
      return true;
    }
    return version != _changeVersion(d);
  }

  /// Steps 4 to 13 of section 8.3, with the differences of section 21.4 for
  /// a message with a key in `origin`.
  Future<(String?, List<Uint8List>)> _change(
    String sender,
    RecordRef rec,
    Map<String, Object?> d,
  ) async {
    final key = uuidKey(rec.id);
    if (key == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    if (_changeProblem(d, rec.version)) throw _Reject('INVALID_MESSAGE');
    final originBytes = d['origin'] as Uint8List?;
    final origin = originBytes == null ? null : _hex(originBytes);
    final of = origin == null ? null : _senderOf(origin);
    if (origin != null) {
      if (origin == keyHex ||
          siblings.contains(origin) ||
          removed.contains(origin)) {
        throw _Reject('INVALID_MESSAGE');
      }
      if (of == null) throw _Reject('RECORD_UNKNOWN');
    }
    final Ref ref = (serial: of?.serial ?? 0, key: key);
    final type = d['type']! as String;
    final entries = (d['fields']! as List<Object?>)
        .cast<Map<String, Object?>>();
    final texts = <String, String>{};
    for (final entry in entries) {
      final fp = _hex(entry['schema']! as Uint8List);
      final text = origin == null
          ? schemaText(fp)
          : of!.schemas[fp] ?? _offered[sender]![fp];
      if (text == null) {
        throw _Reject('SCHEMA_UNKNOWN', fingerprint: _unhex(fp));
      }
      texts[fp] = text;
    }
    final lists = {
      for (final text in {..._schemas.values, ...texts.values})
        for (final schema in [_schemaOf(text)])
          if (recordName(schema) == type)
            for (final f in (schema as RecordSchema).fields)
              if (elementMember(schema, f.name) == 'name') f.name,
    };
    for (final entry in entries) {
      final name = entry['name']! as String;
      final schema = _schemaOf(texts[_hex(entry['schema']! as Uint8List)]!);
      final within = isWithinPart(name);
      if (within && !lists.contains(fieldOf(name))) {
        throw _Reject('INVALID_MESSAGE');
      }
      if ((!within && recordName(schema) != type) ||
          _partType(schema, name) == null) {
        throw _Reject('INVALID_MESSAGE');
      }
    }
    final held = _held(ref);
    final names = <String?>{?held?.type};
    if (of != null && of.records.containsKey(key)) {
      names.add(of.records[key]!.type);
    }
    if (names.any((n) => n != null && n != type)) {
      throw _Reject('TYPE_CHANGED');
    }
    if (origin == null &&
        !((d['whole']! as bool) ||
            (held != null &&
                (held.state.fields.isNotEmpty ||
                    held.state.removal == null)))) {
      throw _Reject('RECORD_UNKNOWN');
    }
    final invalid = <_Reject?>[];
    for (final entry in entries) {
      final value = entry['value'] as Uint8List?;
      if (value == null) continue;
      final name = entry['name']! as String;
      final schema = _schemaOf(texts[_hex(entry['schema']! as Uint8List)]!);
      invalid.add(_checkPart(schema, name, value));
    }
    final firstInvalid = invalid.nonNulls.firstOrNull;
    if (firstInvalid != null) throw firstInvalid;
    final removal = d['removal'] as Map<String, Object?>?;
    final keep = d['keep'] as Map<String, Object?>?;
    final other = SyncState(
      {
        for (final e in entries)
          e['name']! as String: FieldState(
            e['value'] as Uint8List?,
            e['schema']! as Uint8List,
            e['stamp']! as int,
            e['device']! as Uint8List,
          ),
      },
      removal: removal == null
          ? null
          : Removal(
              removal['stamp']! as int,
              removal['device']! as Uint8List,
              stands: removal['stands']! as bool,
            ),
      stateStamp: d['state']! as int,
      keep: keep == null
          ? null
          : Keep(
              keep['stamp']! as int,
              keep['device']! as Uint8List,
              keep['version']! as int,
              givenUp: keep['given_up']! as bool,
            ),
    );
    final own = held?.state;
    final before = own == null ? <Object>{} : partsOf(own);
    final took = own == null || merge(own, other).took;
    final done = deviceMerge(
      own,
      other,
      nowMs: _clock.nowMs,
      highest: highest,
      r: took ? _draw() : 0,
      siblingStamp: held?.siblingStamp,
      toPass: held?.toPass,
    );
    final record = held ?? SetRecord(type, done.state);
    if (held == null) {
      if (ref.serial == 0) {
        records[key] = record;
        _ids[key] = rec.id;
      } else {
        _layers[ref] = record;
        _senders[ref.serial]!.ids.putIfAbsent(key, () => rec.id);
      }
    }
    record.state = done.state;
    highest = done.highest;
    if (ref.serial == 0) {
      record
        ..siblingStamp = done.siblingStamp
        ..toPass = done.toPass;
      _keepSchemas(done.state);
    } else {
      for (final f in done.state.fields.values) {
        final fp = _hex(f.schema);
        final text = texts[fp];
        if (text != null) {
          _senders[ref.serial]!.schemas.putIfAbsent(fp, () => text);
        }
      }
    }
    final mine = partsOf(done.state);
    final theirs = partsOf(other);
    final outcome = took
        ? 'APPLIED'
        : (mine.containsAll(theirs) ? 'DUPLICATE' : 'STALE');
    final kept = _keptOf(sender, ref)..known = true;
    kept.delivered = kept.delivered.union(theirs).intersection(mine);
    final namesBack = {
      for (final p in theirs.difference(mine))
        if (p is NamedField) p.$1,
    };
    final again = <Object>{
      for (final p in mine)
        if ((p is Removal && other.removal != null && other.removal != p) ||
            (p is Keep && other.keep != null && other.keep != p) ||
            (p is NamedField && namesBack.contains(p.$1)))
          p,
    };
    if (again.isNotEmpty) {
      kept
        ..delivered = kept.delivered.difference(again)
        ..want = true;
    }
    if ((d['whole']! as bool) && record.incomplete) {
      record.incomplete = false;
      for (final s in siblings) {
        final waiting = _keptOf(s, ref);
        if (waiting._barred) {
          waiting
            .._barred = false
            ..want = true;
        }
      }
    }
    if (took && ref.serial != 0) {
      _layerMoved(ref);
      _laterAck(ref);
    }
    final stamp = done.state.stateStamp;
    _acks[sender]!.add({
      'id': rec.id,
      'version': rec.version,
      'outcome': outcome,
      'receiver_version': stamp ?? rec.version,
      'kept_fields': <String>[],
    });
    _dueFor(ref, mine.difference(before), but: sender);
    return (outcome, await _sendDue());
  }

  /// Steps 11 and 12 of section 8.3 for the value of a field state: rejects
  /// with `UNDECODABLE` what does not decode, and returns the `VALUE_INVALID`
  /// of a value that breaks a rule, which step 12 reports.
  _Reject? _checkPart(Schema schema, String name, Uint8List value) {
    final type = _partType(schema, name)!;
    final Object? decoded;
    try {
      decoded = type.decode(value);
    } on Object {
      throw _Reject('UNDECODABLE');
    }
    final valueSchema = type.valueSchema;
    if (decoded == null || valueSchema == null) return null;
    try {
      checkValue(valueSchema, decoded, name, depthOffset: 1);
    } on AxtException catch (e) {
      if (e.code == ErrorCode.undecodable) throw _Reject('UNDECODABLE');
      return _Reject('VALUE_INVALID', field: e.field);
    }
    final member = type.member;
    if (member != null && isElementPart(name)) {
      final element = decoded as Map<String, Object?>;
      if (elementKey(element[member]) != keyOf(name)) {
        return _Reject('VALUE_INVALID', field: fieldPath('$name.$member'));
      }
    }
    return null;
  }

  /// The type of the value of the field state [name] of [schema] (sync.md,
  /// sections 25.2 and 25.9), or null for a name the schema has no field
  /// state of.
  _PartType? _partType(Schema schema, String name) {
    final field = fieldOf(name);
    final key = keyOf(name);
    if (isWithinPart(name)) {
      final sub = name.substring(name.lastIndexOf('/') + 1);
      final one = recordName(schema) == key ? fieldNamed(schema, sub) : null;
      return one == null ? null : _PartType(one.schema);
    }
    final member = elementMember(schema, field);
    if (member == null) {
      if (key != null) return null;
      final one = fieldNamed(schema, name);
      return one == null ? null : _PartType(one.schema);
    }
    if (key != null && !isKeyText(member, key)) return null;
    final items = (fieldNamed(schema, field)!.schema as ArraySchema).items;
    return key == null ? _PartType.order() : _PartType.element(items, member);
  }

  // --- acknowledgements and errors (sections 9.2, 9.3 and 11.3) ---

  Future<List<Uint8List>> _ack(String sender, Map<String, Object?> d) async {
    final entries = (d['records']! as List<Object?>)
        .cast<Map<String, Object?>>();
    if (entries.isEmpty || entries.length > _maxAckRecords) {
      throw _Reject('INVALID_MESSAGE');
    }
    final met = <(String, int)>{};
    for (final e in entries) {
      final k = uuidKey(e['id']! as String);
      final version = e['version']! as int;
      if (k == null || version < 1 || !met.add((k, version))) {
        throw _Reject('INVALID_MESSAGE');
      }
      if (!const {'APPLIED', 'DUPLICATE', 'STALE'}.contains(e['outcome']) ||
          (e['receiver_version']! as int) < 1 ||
          (e['kept_fields']! as List<Object?>).isNotEmpty) {
        throw _Reject('INVALID_MESSAGE');
      }
    }
    for (final e in entries) {
      final k = uuidKey(e['id']! as String)!;
      final version = e['version']! as int;
      final request = _requests[sender];
      if (request != null &&
          k == uuidKey(request.$1) &&
          version == 1 &&
          e['outcome'] != 'STALE') {
        _requests.remove(sender);
        _answered = true;
        for (final MapEntry(key: (s, _), value: kept) in _kept.entries) {
          if (s == sender) kept.want = true;
        }
        continue;
      }
      final forward = _forwards[sender]![k];
      if (forward != null && version == 1) {
        _forwards[sender]!.remove(k);
        if (_keptHashes().contains(forward.hash)) {
          _fdelivered[sender]!.add(forward.hash);
        }
        final removal = _removalOf(forward.hash);
        if (removal != null) _refusedAgain(sender, removal);
        for (final MapEntry(key: (s, ref), value: kept) in _kept.entries) {
          if (s == sender &&
              kept._waiting &&
              ref.serial == forward.serial &&
              kept._unknowns < 2) {
            kept
              .._waiting = false
              ..want = true;
          }
        }
        continue;
      }
      final sent = _sent[sender]!.remove((k, version));
      if (sent == null) continue;
      final (marks, _, ref) = sent;
      final held = _held(ref)!;
      final kept = _kept[(sender, ref)]!
        ..known = true
        .._unknowns = 0;
      kept.delivered.addAll(partsOf(held.state).intersection(marks));
      final receiver = e['receiver_version']! as int;
      if (receiver > highest) highest = receiver;
      if (ref.serial == 0) {
        final s = held.siblingStamp;
        held.siblingStamp = s == null || receiver > s ? receiver : s;
      }
    }
    return _sendDue();
  }

  Future<List<Uint8List>> _error(String sender, Map<String, Object?> d) async {
    final code = d['code']! as String;
    final rec = d['record'] as Map<String, Object?>?;
    final key = rec == null ? null : uuidKey(rec['id']! as String);
    final version = rec?['version'] as int?;
    final request = _requests[sender];
    if (request != null &&
        rec != null &&
        key == uuidKey(request.$1) &&
        version == 1) {
      return code == 'FORMAT_UNSUPPORTED' ? [await _resync(sender)] : [];
    }
    final forward = key == null ? null : _forwards[sender]![key];
    if (forward != null && version == 1) {
      final h = forward.hash;
      final signer = _signerOf(h);
      final fingerprint = d['fingerprint'] as Uint8List?;
      if (code == 'FORMAT_UNSUPPORTED' &&
          fingerprint != null &&
          _hex(fingerprint) == _hex(crc64ToBytes(envelopeFingerprint))) {
        _fgone[sender]!.remove(h);
      } else if (code == 'NOT_ACCEPTED' &&
          _facked[sender]!.contains(signer) &&
          !_fretried[sender]!.contains(h)) {
        _forwards[sender]!.remove(key);
        _fretried[sender]!.add(h);
        _fgone[sender]!.remove(h);
      } else {
        if (code == 'NOT_ACCEPTED') _frefused[sender]!.add(h);
        _forwards[sender]!.remove(key);
        _fsettled[sender]!.add(h);
      }
      return _sendDue();
    }
    final sent = key == null ? null : _sent[sender]![(key, version!)];
    if (sent == null) return [];
    final ref = sent.$3;
    final held = _held(ref)!;
    final kept = _kept[(sender, ref)]!;
    if (code == 'SCHEMA_UNKNOWN') {
      final fingerprint = d['fingerprint'] as Uint8List?;
      if (fingerprint != null) {
        final fp = _hex(fingerprint);
        _accepted[sender]!.remove(fp);
        _pending[sender]!.removeWhere((_, v) => v.$1 == fp);
      }
      kept.want = true;
    } else if (code == 'RECORD_UNKNOWN' && ref.serial != 0) {
      kept
        ..known = false
        ..delivered = {}
        ..want = true
        .._waiting = true
        .._unknowns += 1;
      for (final (raw, _) in _senders[ref.serial]!.kept()) {
        _undeliver(sender, raw);
      }
    } else if (code == 'RECORD_UNKNOWN') {
      kept
        ..known = false
        ..delivered = {}
        ..want = true
        .._barred = held.incomplete;
    } else if (code == 'FORMAT_UNSUPPORTED') {
      kept.want = true;
    } else {
      _sent[sender]!.remove((key, version));
      kept
        .._settled = held.state.stateStamp
        .._flight = null;
    }
    return _sendDue();
  }

  /// Steps 4 to 7 of section 11.1: a `RESYNC` of a sibling.
  Future<List<Uint8List>> _request(String sender, RecordRef rec) async {
    final request = uuidKey(rec.id);
    if (request == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    if (rec.version != 1) throw _Reject('INVALID_MESSAGE');
    final state = _acted[sender]![request];
    if (state != null) {
      if (state == 'acknowledged') {
        _acks[sender]!.add(_requestEntry(rec.id, 'DUPLICATE'));
      }
      return [];
    }
    _acted[sender]![request] = 'answering';
    _answering[sender]![request] = rec.id;
    _sent[sender] = {};
    final refs = _refs();
    _left[sender] = {...refs};
    for (final ref in refs) {
      _keptOf(sender, ref)
        ..known = false
        ..delivered = {}
        ..want = true
        .._fresh = true
        .._flight = null
        .._settled = null
        .._waiting = false
        .._unknowns = 0;
    }
    _forgetForwards(sender);
    _fanswer[sender] = true;
    return _sendDue();
  }

  /// An offer of a sibling: every type of a valid one is accepted, a
  /// description that is not valid declined (section 7.2).
  Future<List<Uint8List>> _offerOf(
    String sender,
    Map<String, Object?> d,
  ) async {
    final offerId = d['offer_id']! as String;
    final types = (d['types']! as List<Object?>).cast<Map<String, Object?>>();
    if (uuidKey(offerId) == null ||
        types.isEmpty ||
        types.length > _maxOfferTypes) {
      throw _Reject('OFFER_INVALID');
    }
    final names = <String>[];
    final declined = <String>[];
    final texts = <String, String>{};
    final described = <String, Description>{};
    for (final t in types) {
      if ((t['count']! as int) < 0) throw _Reject('OFFER_INVALID');
      final description = t['description']! as Description;
      final kind = description['kind']! as Branch;
      if (kind.name != 'axt.ObjectField') throw _Reject('OFFER_INVALID');
      final name = (kind.value! as Map<String, Object?>)['name']! as String;
      final TypeDescription type;
      try {
        type = TypeDescription.of(description);
      } on AxtException {
        declined.add(name);
        continue;
      }
      names.add(name);
      final fp = fingerprintOf(type.schemaText);
      texts[fp] = type.schemaText;
      described[fp] = description;
    }
    final all = [...declined, ...names];
    if (all.toSet().length != all.length || texts.length != names.length) {
      throw _Reject('OFFER_INVALID');
    }
    for (final MapEntry(key: fp, value: text) in texts.entries) {
      _offered[sender]![fp] = schemaText(fp) ?? text;
      _descriptions.putIfAbsent(fp, () => described[fp]!);
    }
    return [
      if (names.isNotEmpty)
        await _message(Kind.accept, null, {
          'to': _unhex(sender),
          'offer_id': offerId,
          'types': names,
        }),
      if (declined.isNotEmpty)
        await _message(Kind.decline, null, {
          'to': _unhex(sender),
          'offer_id': offerId,
          'types': [
            for (final n in declined)
              {'type': n, 'reason': 'DESCRIPTION_INVALID'},
          ],
        }),
    ];
  }

  /// An `ACCEPT` or a `DECLINE` of a sibling for the device's latest offer
  /// of a schema (section 7.2).
  Future<List<Uint8List>> _answer(String sender, Map<String, Object?> d) async {
    final offerKey = uuidKey(d['offer_id']! as String);
    final offer = offerKey == null ? null : _pending[sender]![offerKey];
    if (offer == null) return [];
    final (fp, name) = offer;
    final types = d['types']! as List<Object?>;
    final accepted = types.every((t) => t is String);
    final named = [
      for (final t in types)
        t is String ? t : (t! as Map<String, Object?>)['type'],
    ];
    if (named.length != 1 || named.first != name) {
      throw _Reject('INVALID_MESSAGE');
    }
    _pending[sender]!.remove(offerKey);
    (accepted ? _accepted : _declined)[sender]!.add(fp);
    return _sendDue();
  }

  // --- the senders it knows when a session begins, or in a backup ---

  /// A known sender in the form of conformance.md, section 5.14: its keys,
  /// its kept messages with the siblings each is delivered to, and the
  /// owner's layers of its records.
  void know(Map<String, Object?> v, Uint8List Function(Object?) bytesOf) {
    final sender = _newSender(v['origin']! as String);
    final knownBy = v['known_by'] ?? 'user';
    if (knownBy != 'user') {
      sender.knownBy = {...(knownBy as List<Object?>).cast<String>()};
    }
    final keys = _keys(sender);
    keys.current
      ..clear()
      ..addAll((v['current']! as List<Object?>).cast<String>());
    keys.removed
      ..clear()
      ..addAll((v['removed']! as List<Object?>).cast<String>());
    for (final group in ['chain', 'manifests', 'records']) {
      for (final item
          in (v[group]! as List<Object?>).cast<Map<String, Object?>>()) {
        final raw = bytesOf(item['message']);
        final envelope = decodeMessage(raw);
        for (final s in (item['delivered']! as List<Object?>).cast<String>()) {
          _fdelivered[s]?.add(shaOf(raw));
        }
        if (group == 'chain') {
          sender.chain.add(raw);
        } else if (group == 'manifests') {
          final manifest = _body(Kind.manifest, envelope.body);
          sender.manifests[_hex(envelope.sender)] = (
            manifest['revision']! as int,
            raw,
          );
        } else {
          final text = item['schema'] as String?;
          final schema = text == null ? null : _schemaOf(text) as RecordSchema;
          final values = schema == null
              ? <String, Uint8List>{}
              : _recordValues(schema, fingerprintOf(text!), envelope.body);
          _keepRecord(
            sender,
            envelope.record!,
            envelope.kind,
            schema == null ? item['type'] as String? : schema.fullName,
            raw,
            text,
            values,
          );
        }
      }
    }
    for (final item
        in ((v['proposals'] ?? const <Object?>[]) as List<Object?>)
            .cast<Map<String, Object?>>()) {
      final raw = bytesOf(item['message']);
      final envelope = decodeMessage(raw);
      final d = _proposalBody(raw);
      for (final s in (item['delivered']! as List<Object?>).cast<String>()) {
        _fdelivered[s]?.add(shaOf(raw));
      }
      sender._proposals[uuidKey(d['proposal_id']! as String) ?? ''] = _Proposal(
        raw,
        uuidKey(envelope.record!.id)!,
        0,
        shown: true,
      );
    }
    for (final item
        in (v['layers']! as List<Object?>).cast<Map<String, Object?>>()) {
      final state = item['state']! as SyncState;
      final key = uuidKey(item['id']! as String)!;
      final ref = (serial: sender.serial, key: key);
      _layers[ref] = SetRecord(item['type']! as String, state);
      sender.ids.putIfAbsent(key, () => item['id']! as String);
      for (final MapEntry(key: sibling, value: s)
          in (item['siblings']! as Map<String, Object?>).entries) {
        final m = s! as Map<String, Object?>;
        final parts = <Object>{
          for (final name in (m['delivered']! as List<Object?>).cast<String>())
            (name, state.fields[name]!),
          if (m['removal']! as bool) state.removal!,
          if (m['keep']! as bool) state.keep!,
        };
        final known = m['known']! as bool;
        _kept[(sibling, ref)] = SiblingRecord(
          known: known,
          delivered: parts,
          want: !known || !_sameParts(parts, partsOf(state)),
        );
      }
    }
  }

  void _keepRecord(
    OtherSender sender,
    RecordRef rec,
    Kind kind,
    String? name,
    Uint8List raw,
    String? text,
    Map<String, Uint8List> values,
  ) {
    final key = uuidKey(rec.id)!;
    final old = sender.records[key];
    final type = kind != Kind.data && name == null ? old?.type : name;
    final beside = kind == Kind.data || old == null
        ? null
        : (old.there ? old : old.beside);
    sender.records[key] = SenderLayer(
      type,
      rec.version,
      raw,
      there: kind == Kind.data,
      schema: text,
      values: values,
      beside: beside,
    );
    sender.ids.putIfAbsent(key, () => rec.id);
    if (text != null) {
      sender.schemas.putIfAbsent(fingerprintOf(text), () => text);
    }
  }

  // --- a FORWARD of a sibling (sections 18 and 19) ---

  /// Steps 4 to 16 of section 18.3.
  Future<(String?, List<Uint8List>)> _forward(
    String sender,
    RecordRef rec,
    Map<String, Object?> d,
  ) async {
    if (uuidKey(rec.id) == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    if (rec.version != 1) throw _Reject('INVALID_MESSAGE');
    final raw = d['message']! as Uint8List;
    final (inner, schema) = _innerMessage(raw, d['schema'] as String?);
    final signer = _hex(inner.sender);
    if (!await verifyLiveMessage(raw, inner.sender)) {
      throw _Reject('SIGNATURE_INVALID');
    }
    final kind = inner.kind;
    final chain = kind == Kind.deviceAdd || kind == Kind.deviceRemove;
    String? device;
    if (chain) {
      try {
        device = _hex(
          (decodeBody(kind, inner.body)! as Map<String, Object?>)['device']!
              as Uint8List,
        );
      } on AxtException {
        device = null;
      }
    }
    if (kind == Kind.deviceRemove && device != null) {
      _fremovals[sender]!.add(device);
    }
    if (signer == keyHex ||
        siblings.contains(signer) ||
        removed.contains(signer)) {
      throw _Reject('INVALID_MESSAGE');
    }
    final named = [signer, ?device];
    final before = {..._senders.keys};
    final result = await _forwardKnown(
      sender,
      rec,
      d,
      inner,
      schema,
      raw,
      signer,
      named,
    );
    for (final serial in _senders.keys.toSet().difference(before)) {
      _senders[serial]!.knownBy = {sender};
    }
    final of = _senderOf(signer);
    of?.knownBy?.add(sender);
    return result;
  }

  /// Steps 7 to 11 of section 18.3 on the body of a `FORWARD`: the envelope
  /// of the message inside and, for a `DATA`, the schema that `schema` holds.
  (Envelope, RecordSchema?) _innerMessage(Uint8List m, String? text) {
    final Envelope inner;
    try {
      inner = decodeMessage(m);
    } on AxtException catch (e) {
      throw _Reject(
        e.code == ErrorCode.formatUnsupported
            ? 'FORMAT_UNSUPPORTED'
            : 'INVALID_MESSAGE',
        fingerprint: e.code == ErrorCode.formatUnsupported
            ? Uint8List.fromList(m.sublist(2, 10))
            : null,
      );
    }
    final kind = inner.kind;
    if (!_forwarded.contains(kind)) throw _Reject('INVALID_MESSAGE');
    if ((inner.record == null) == _withRecord.contains(kind)) {
      throw _Reject('INVALID_MESSAGE');
    }
    final body = inner.body;
    if (kind == Kind.delete) {
      if (body.isNotEmpty) throw _Reject('INVALID_MESSAGE');
    } else if (kind == Kind.data) {
      if (body.length < 10 || body[0] != 0xc3 || body[1] != 0x01) {
        throw _Reject('INVALID_MESSAGE');
      }
    } else {
      final expected = crc64ToBytes(axtRawSchema(kind.bodySchema!).crc64);
      if (body.length < 10 ||
          body[0] != 0xc3 ||
          body[1] != 0x01 ||
          _hex(body.sublist(2, 10)) != _hex(expected)) {
        throw _Reject('INVALID_MESSAGE');
      }
    }
    if ((text == null) == (kind == Kind.data)) {
      throw _Reject('INVALID_MESSAGE');
    }
    if (text == null) return (inner, null);
    if (utf8.encode(text).length > _maxSchemaBytes) throw _Reject('TOO_LARGE');
    final Object? json;
    try {
      json = jsonDecode(text);
    } on FormatException {
      throw _Reject('INVALID_MESSAGE');
    }
    if (_jsonDepth(json, 1) > _maxSchemaDepth) throw _Reject('TOO_LARGE');
    final Schema schema;
    try {
      schema = _schemaOf(text);
    } on AxtException {
      throw _Reject('INVALID_MESSAGE');
    }
    if (schema is! RecordSchema ||
        fingerprintOf(text) != _hex(body.sublist(2, 10))) {
      throw _Reject('INVALID_MESSAGE');
    }
    return (inner, schema);
  }

  /// The nesting of a JSON value as envelope.md, section 8, counts it.
  static int _jsonDepth(Object? value, int depth) => switch (value) {
    Map() => value.values.fold(
      depth,
      (m, v) => _maxOf(m, _jsonDepth(v, depth + 1)),
    ),
    List() => value.fold(depth, (m, v) => _maxOf(m, _jsonDepth(v, depth + 1))),
    _ => depth,
  };

  static int _maxOf(int a, int b) => a > b ? a : b;

  /// A forgotten key that the inner message names makes its sender known
  /// again (section 20.5).
  Future<(String?, List<Uint8List>)> _forwardKnown(
    String sender,
    RecordRef rec,
    Map<String, Object?> d,
    Envelope inner,
    RecordSchema? schema,
    Uint8List raw,
    String signer,
    List<String> named,
  ) async {
    final back = _forgotten
        .where((f) => named.any(f.current.contains))
        .firstOrNull;
    if (back == null) {
      return _forwardInner(sender, rec, d, inner, schema, raw, signer);
    }
    final book = _book.copy();
    final senders = {..._senders};
    final serial = _serial;
    final forgotten = [..._forgotten];
    _forgotten.remove(back);
    for (final k in back.removed) {
      _book.refused.remove(k);
    }
    _serial++;
    _book.senders.add(
      _BookSender(_serial, [...back.current], [...back.removed]),
    );
    _senders[_serial] = OtherSender(_serial, back.origin);
    try {
      final (outcome, sent) = await _forwardInner(
        sender,
        rec,
        d,
        inner,
        schema,
        raw,
        signer,
      );
      return (outcome, [...sent, ...await _ask(sender)]);
    } on _Reject {
      _book = book;
      _senders
        ..clear()
        ..addAll(senders);
      _serial = serial;
      _forgotten
        ..clear()
        ..addAll(forgotten);
      rethrow;
    }
  }

  /// Steps 14 to 16 of section 18.3.
  Future<(String?, List<Uint8List>)> _forwardInner(
    String sender,
    RecordRef rec,
    Map<String, Object?> d,
    Envelope inner,
    RecordSchema? schema,
    Uint8List raw,
    String signer,
  ) async {
    final kind = inner.kind;
    final chain = kind == Kind.deviceAdd || kind == Kind.deviceRemove;
    if (_book.refused.contains(signer) && !chain) {
      throw _Reject('NOT_ACCEPTED');
    }
    final of = _senderOf(signer);
    if (_recordMessages.contains(kind) &&
        of != null &&
        _keys(of).removed.contains(signer) &&
        !_hasRemoval(sender, of, signer)) {
      throw _Reject('NOT_ACCEPTED')..removedKey = true;
    }
    final bool took;
    if (chain) {
      took = await _chainMessage(raw, forwarded: true, sibling: sender);
    } else if (kind == Kind.manifest) {
      took = await _manifestOf(signer, inner.body, raw, sender, live: false);
    } else if (kind == Kind.proposal) {
      took = _forwardedProposal(signer, inner, raw);
    } else {
      took = _forwardedRecord(
        signer,
        inner,
        schema,
        d['schema'] as String?,
        raw,
        sender,
      );
    }
    final outcome = took ? 'APPLIED' : 'DUPLICATE';
    if (kind == Kind.deviceRemove) {
      final removedKey = _hex(
        (decodeBody(kind, inner.body)! as Map<String, Object?>)['device']!
            as Uint8List,
      );
      _facked[sender]!.add(removedKey);
      _afterAcks.add((sender, removedKey));
    }
    if (_keptHashes().contains(shaOf(raw))) {
      _fdelivered[sender]!.add(shaOf(raw));
    }
    _acks[sender]!.add(_requestEntry(rec.id, outcome));
    return (outcome, await _sendDue());
  }

  bool _hasRemoval(String sibling, OtherSender sender, String key) {
    if (_fremovals[sibling]!.contains(key)) return true;
    return sender.chain.any(
      (m) =>
          _removalOf(shaOf(m)) == key &&
          _fdelivered[sibling]!.contains(shaOf(m)),
    );
  }

  Uint8List? _keptByHash(String h) {
    for (final sender in _senders.values) {
      for (final (m, _) in sender.kept()) {
        if (shaOf(m) == h) return m;
      }
    }
    return null;
  }

  String? _removalOf(String h) {
    final m = _keptByHash(h);
    if (m == null) return null;
    final envelope = decodeMessage(m);
    if (envelope.kind != Kind.deviceRemove) return null;
    return _hex(
      (decodeBody(Kind.deviceRemove, envelope.body)!
              as Map<String, Object?>)['device']!
          as Uint8List,
    );
  }

  String? _signerOf(String h) {
    final m = _keptByHash(h);
    return m == null ? null : _hex(decodeMessage(m).sender);
  }

  void _refusedAgain(String sibling, String key) {
    for (final h in _frefused[sibling]!.toList()) {
      if (_signerOf(h) == key) {
        _frefused[sibling]!.remove(h);
        _fsettled[sibling]!.remove(h);
        _fgone[sibling]!.remove(h);
      }
    }
  }

  /// A `DEVICE_ADD` or a `DEVICE_REMOVE` of another app by the steps of
  /// keys.md, section 5.5, and for a forwarded one with the differences of
  /// section 19.3: whether the device applied it, or keeps a forwarded
  /// removal to try it again.
  Future<bool> _chainMessage(
    Uint8List raw, {
    required bool forwarded,
    String? sibling,
  }) async {
    final DeviceChange c;
    try {
      c = DeviceChange.decode(raw);
    } on AxtException {
      throw _Reject('INVALID_MESSAGE');
    }
    if (!await c.signatureVerifies() || !await c.deviceVerifies()) {
      throw _Reject('DEVICE_REJECTED');
    }
    final signer = _hex(c.signer);
    final device = _hex(c.device);
    final wasRefused = [
      for (final k in [signer, device])
        if (forwarded && _book.refused.contains(k)) k,
    ];
    for (final k in wasRefused) {
      _book.refused.remove(k);
    }
    final before = {for (final s in _book.senders) s.serial};
    var result = _book.place(c.isAdd, signer, device);
    _BookSender? fresh;
    if (result == _Place.notPlaced && forwarded) {
      fresh = _BookSender(_serial + 1, [signer]);
      _book.senders.add(fresh);
      result = _book.place(c.isAdd, signer, device);
    }
    if (result == _Place.rejected &&
        forwarded &&
        _signerRemoved(c.isAdd, signer, device)) {
      _early.add((
        raw: raw,
        signer: signer,
        device: device,
        add: c.isAdd,
        sibling: sibling,
      ));
      return true;
    }
    if (result == _Place.rejected ||
        result == _Place.notPlaced ||
        result == _Place.refused) {
      if (fresh != null) _book.senders.remove(fresh);
      _book.refused.addAll(wasRefused);
      throw _Reject('DEVICE_REJECTED');
    }
    _follow(before);
    final sender = _senderOf(signer)!;
    if (result == _Place.applied) {
      _applied(sender, c.isAdd, device, raw);
      return true;
    }
    final early = !c.isAdd && _keys(sender).current.contains(signer);
    if (forwarded && early && !identical(_senderOf(device), sender)) {
      _early.add((
        raw: raw,
        signer: signer,
        device: device,
        add: false,
        sibling: sibling,
      ));
      return true;
    }
    _book.refused.addAll(wasRefused);
    return false;
  }

  bool _signerRemoved(bool add, String signer, String device) {
    final s = _book.senderOf(signer);
    final t = _book.senderOf(device);
    if (!add ||
        s == null ||
        !s.removed.contains(signer) ||
        _book.refused.contains(device)) {
      return false;
    }
    return t == null || (!identical(t, s) && t.single);
  }

  void _applied(OtherSender sender, bool add, String device, Uint8List raw) {
    sender.chain.add(raw);
    if (!add) {
      sender.manifests.remove(device);
      sender.live.remove(device);
      return;
    }
    var again = true;
    while (again) {
      again = false;
      for (final item in [..._early]) {
        final before = {for (final s in _book.senders) s.serial};
        if (_book.place(item.add, item.signer, item.device) == _Place.applied) {
          _early.remove(item);
          _follow(before);
          final of = _senderOf(item.signer)!;
          of.chain.add(item.raw);
          if (!item.add) of.manifests.remove(item.device);
          final s = item.sibling;
          if (s != null && _fdelivered.containsKey(s)) {
            _fdelivered[s]!.add(shaOf(item.raw));
          }
          again = true;
        }
      }
    }
  }

  /// Brings what the device keeps of each sender in step with their keys: a
  /// new known sender, or two senders that joined (section 23.4).
  void _follow(Set<int> before) {
    final names = {for (final k in _book.senders) k.serial: k};
    for (final serial in names.keys.toList()..sort()) {
      if (_senders.containsKey(serial)) continue;
      if (serial > _serial) _serial = serial;
      _senders[serial] = OtherSender(serial, names[serial]!.current.first);
    }
    for (final serial in _senders.keys.toList()..sort()) {
      if (names.containsKey(serial)) continue;
      final gone = _senders.remove(serial)!;
      final stay =
          _senders[names.values
              .firstWhere((k) => k.current.contains(gone.first))
              .serial]!;
      _join(stay, gone);
    }
  }

  void _join(OtherSender stay, OtherSender gone) {
    stay.chain.addAll(gone.chain);
    stay.manifests.addAll(gone.manifests);
    stay.live.addAll(gone.live);
    for (final e in gone.schemas.entries) {
      stay.schemas.putIfAbsent(e.key, () => e.value);
    }
    final keys = {
      ...gone.records.keys,
      ...gone.ids.keys,
      for (final r in _layers.keys)
        if (r.serial == gone.serial) r.key,
    }.toList()..sort();
    for (final key in keys) {
      stay.ids.putIfAbsent(key, () => gone.ids[key] ?? '');
      final mine = stay.records[key];
      final theirs = gone.records[key];
      if (theirs != null && (mine == null || theirs.version > mine.version)) {
        stay.records[key] = theirs;
      }
      final Ref ref = (serial: stay.serial, key: key);
      final Ref old = (serial: gone.serial, key: key);
      final other = _layers.remove(old);
      for (final s in siblings) {
        _kept.remove((s, old));
      }
      _later.remove(old);
      if (other == null) continue;
      final held = _layers[ref];
      final own = held?.state;
      final took = own == null || merge(own, other.state).took;
      final done = deviceMerge(
        own,
        other.state,
        nowMs: _clock.nowMs,
        highest: highest,
        r: took ? _draw() : 0,
      );
      highest = done.highest;
      final layer = held ?? (_layers[ref] = SetRecord(other.type, done.state));
      final before = own == null ? <Object>{} : partsOf(own);
      layer.state = done.state;
      if (took) {
        _dueFor(ref, partsOf(done.state).difference(before));
        _layerMoved(ref);
      }
    }
    for (final s in siblings) {
      _forwards[s]!.updateAll(
        (_, v) => v.serial == gone.serial
            ? (hash: v.hash, day: v.day, id: v.id, serial: stay.serial)
            : v,
      );
    }
  }

  /// A `MANIFEST` of another app (section 19.4; manifest.md, section 6):
  /// whether it becomes the kept manifest of its key.
  Future<bool> _manifestOf(
    String signer,
    Uint8List body,
    Uint8List raw,
    String? sibling, {
    required bool live,
  }) async {
    final Map<String, Object?> manifest;
    try {
      manifest = await checkManifest(body, 1);
    } on AxtException {
      throw _Reject('MANIFEST_INVALID');
    }
    var sender = _senderOf(signer);
    if (sender != null && _keys(sender).removed.contains(signer)) return false;
    final revision = manifest['revision']! as int;
    final kept = sender?.manifests[signer];
    if (kept != null && (live ? revision == kept.$1 : revision <= kept.$1)) {
      if (sibling != null && revision < kept.$1) _undeliver(sibling, kept.$2);
      return false;
    }
    if (sibling != null && sender != null && sender.live.contains(signer)) {
      return false;
    }
    sender ??= _newSender(signer);
    sender.manifests[signer] = (revision, raw);
    if (live) {
      sender.live.add(signer);
    } else if (sibling == null) {
      sender.live.remove(signer);
    }
    return true;
  }

  /// A forwarded `DATA`, `DELETE` or `WITHDRAW` by the steps of section
  /// 19.5: whether the device took it into the sender's layer.
  bool _forwardedRecord(
    String signer,
    Envelope inner,
    RecordSchema? schema,
    String? text,
    Uint8List raw,
    String sibling,
  ) {
    final rec = inner.record!;
    final kind = inner.kind;
    if (kind == Kind.withdraw) {
      final to = _hex(_body(Kind.withdraw, inner.body)['to']! as Uint8List);
      if (to != keyHex && !siblings.contains(to) && !removed.contains(to)) {
        throw _Reject('INVALID_MESSAGE');
      }
    }
    final key = uuidKey(rec.id);
    if (key == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    var sender = _senderOf(signer);
    final held = sender?.records[key];
    final layer = sender == null
        ? null
        : _layers[(serial: sender.serial, key: key)];
    final name = schema?.fullName;
    final before = {?held?.type, ?layer?.type};
    if (kind == Kind.data && before.any((n) => n != name)) {
      throw _Reject('TYPE_CHANGED');
    }
    if (held != null && rec.version <= held.version) {
      return _atOrBelow(
        sender!,
        key,
        held,
        kind,
        rec.version,
        raw,
        text,
        inner.body,
        sibling,
      );
    }
    final values = schema == null
        ? <String, Uint8List>{}
        : _recordValues(schema, fingerprintOf(text!), inner.body);
    sender ??= _newSender(signer);
    _keepRecord(sender, rec, kind, name, raw, text, values);
    return true;
  }

  /// A forwarded `PROPOSAL` (shares.md, section 17.1): whether the device
  /// takes it as a new proposal.
  bool _forwardedProposal(String signer, Envelope inner, Uint8List raw) {
    final d = _body(Kind.proposal, inner.body);
    final to = _hex(d['to']! as Uint8List);
    if (to != keyHex && !siblings.contains(to) && !removed.contains(to)) {
      throw _Reject('INVALID_MESSAGE');
    }
    final rec = inner.record!;
    final key = uuidKey(rec.id);
    if (key == null) throw _Reject('RECORD_ID_INVALID');
    if (rec.version < 1) throw _Reject('VERSION_INVALID');
    if (_proposalProblem(d)) throw _Reject('INVALID_MESSAGE');
    var sender = _senderOf(signer);
    if (sender != null && _keys(sender).removed.contains(signer)) return false;
    sender ??= _newSender(signer);
    return _keepProposal(
      sender,
      uuidKey(d['proposal_id']! as String) ?? '',
      raw,
      key,
    );
  }

  bool _keepProposal(
    OtherSender sender,
    String pid,
    Uint8List raw,
    String key,
  ) {
    if (_answers.containsKey((sender.serial, pid)) || _isStopped(sender, key)) {
      return false;
    }
    final held = sender._proposals[pid];
    if (held != null) {
      if (sameBytes(raw, held.message) ||
          shaOf(raw).compareTo(shaOf(held.message)) < 0) {
        return false;
      }
      sender._proposals[pid] = _Proposal(raw, key, held.day, shown: held.shown);
      return true;
    }
    sender._proposals[pid] = _Proposal(
      raw,
      key,
      day,
      shown: _shows(sender, key),
    );
    return true;
  }

  bool _isStopped(OtherSender sender, String key) =>
      _stopped.contains((sender.serial, key)) ||
      _stopped.contains((sender.serial, null));

  bool _shows(OtherSender sender, String key) {
    final held = records[key];
    return held != null &&
        !held.state.deleted &&
        (_shares[key]?.contains(sender.serial) ?? false);
  }

  /// The kept proposals that end, and those shown from now on (shares.md,
  /// section 17.1).
  void tidyProposals() {
    for (final sender in _senders.values) {
      for (final MapEntry(key: pid, value: p)
          in sender._proposals.entries.toList()) {
        final now = _shows(sender, p.record);
        final signer = _hex(decodeMessage(p.message).sender);
        if (!_keys(sender).current.contains(signer) ||
            _isStopped(sender, p.record)) {
          sender._proposals.remove(pid);
        } else if (p.shown && !now) {
          sender._proposals.remove(pid);
        } else if (!p.shown && now) {
          sender._proposals[pid] = _Proposal(
            p.message,
            p.record,
            p.day,
            shown: true,
          );
        } else if (!now && day - p.day >= holdingDays) {
          sender._proposals.remove(pid);
        }
      }
    }
  }

  Future<(bool?, List<Uint8List>)> _takeProposal(
    Uint8List m,
    OtherSender sender,
  ) async {
    final envelope = decodeMessage(m);
    final d = _proposalBody(m);
    final rec = envelope.record!;
    final pid = uuidKey(d['proposal_id']! as String) ?? '';
    final key = uuidKey(rec.id)!;
    final answer = _answers[(sender.serial, pid)];
    if (answer != null) {
      final stored =
          _answeredRecords[(sender.serial, pid)] ??
          RecordRef(rec.id, rec.version);
      final reply = await _message(Kind.proposalReply, stored, {
        'to': envelope.sender,
        'proposal_id': d['proposal_id'],
        'answer': answer,
      });
      return (false, [reply, ...await _sendDue()]);
    }
    return (_keepProposal(sender, pid, m, key), await _sendDue());
  }

  /// The user answers on this device a proposal of the sender [signer] that
  /// it shows (shares.md, sections 15 and 17.1).
  Future<(bool, List<Uint8List>)> answerProposal(
    String signer,
    String proposalId,
    String answer,
  ) async {
    final sender = _senderOf(signer)!;
    final pid = uuidKey(proposalId) ?? '';
    final kept = sender._proposals[pid]!;
    final raw = kept.message;
    final envelope = decodeMessage(raw);
    final d = _proposalBody(raw);
    final rec = envelope.record!;
    final r = (_draw(), _draw());
    if (answer == 'ACCEPTED') {
      final held = records[kept.record]!;
      final fields = (d['fields']! as List<Object?>)
          .cast<Map<String, Object?>>();
      if (!fields.every((f) => _canShow(held.type, f))) {
        return (false, <Uint8List>[]);
      }
      final values = <String, (Uint8List, Uint8List)>{
        for (final f in fields)
          f['name']! as String: (
            f['value']! as Uint8List,
            f['schema']! as Uint8List,
          ),
      };
      for (final f in fields) {
        final name = f['name']! as String;
        final value = f['value']! as Uint8List;
        final fp = f['schema']! as Uint8List;
        final writer = _schemaOf(_schemas[_hex(fp)]!);
        if (isElementPart(name)) {
          final listed = fieldOf(name);
          final ek = keyOf(name)!;
          final order = _order(held.state.fields, listed);
          final there = order.contains(ek);
          final adds = value.isNotEmpty && value[0] == 2;
          if (adds && !there) {
            values[listed] = (orderValue([...order, ek]), fp);
          } else if (!adds && there) {
            values[listed] = (
              orderValue([
                for (final k in order)
                  if (k != ek) k,
              ]),
              fp,
            );
          }
          continue;
        }
        if (!name.contains('/') && elementMember(writer, name) != null) {
          values.remove(name);
          final parts = listChange(writer, name, value, held.state.fields);
          for (final e in parts.entries) {
            values[e.key] = (e.value, fp);
          }
        }
      }
      if (values.isNotEmpty) {
        final done = change(
          held.state,
          device: key,
          action: ChangeAction.set,
          values: {for (final e in values.entries) e.key: e.value.$1},
          schema: values.values.first.$2,
          nowMs: _clock.nowMs,
          nowMsState: _clock.nowMs,
          highest: highest,
          r: r,
          toPass: held.toPass,
        );
        if (!done.made) return (false, <Uint8List>[]);
        final fieldStates = {...done.state!.fields};
        for (final e in values.entries) {
          final f = fieldStates[e.key]!;
          fieldStates[e.key] = FieldState(
            f.value,
            e.value.$2,
            f.stamp,
            f.device,
          );
        }
        final state = SyncState(
          fieldStates,
          removal: done.state!.removal,
          stateStamp: done.state!.stateStamp,
        );
        final before = partsOf(held.state);
        held
          ..state = state
          ..toPass = done.toPass;
        highest = done.highest;
        _dueFor((
          serial: 0,
          key: kept.record,
        ), partsOf(state).difference(before));
      }
    }
    _answers[(sender.serial, pid)] = answer;
    _answeredRecords[(sender.serial, pid)] = RecordRef(rec.id, rec.version);
    sender._proposals.remove(pid);
    final sent = <Uint8List>[];
    if (_keys(sender).current.contains(_hex(envelope.sender))) {
      sent.add(
        await _message(Kind.proposalReply, RecordRef(rec.id, rec.version), {
          'to': envelope.sender,
          'proposal_id': d['proposal_id'],
          'answer': answer,
        }),
      );
    }
    return (true, [...sent, ...await _sendDue()]);
  }

  /// Whether the device can show a proposed value (shares.md, sections 15.1
  /// and 20.1).
  bool _canShow(String type, Map<String, Object?> f) {
    final name = f['name']! as String;
    final fp = _hex(f['schema']! as Uint8List);
    final schemas = {
      for (final e in _schemas.entries) e.key: _schemaOf(e.value),
    };
    final one = _proposalEntry(schemas, type, name, fp);
    if (one == null) return false;
    try {
      one.decode(f['value']! as Uint8List);
    } on Object {
      return false;
    }
    final field = fieldOf(name);
    return schemas.values.any(
      (s) => recordName(s) == type && fieldNamed(s, field) != null,
    );
  }

  _PartType? _proposalEntry(
    Map<String, Schema> schemas,
    String type,
    String name,
    String fp,
  ) {
    final writer = schemas[fp];
    if (writer == null) return null;
    final field = fieldOf(name);
    if (!name.contains('/')) {
      final one = recordName(writer) == type ? fieldNamed(writer, name) : null;
      return one == null ? null : _PartType(one.schema);
    }
    if (isElementPart(name)) {
      final listed =
          recordName(writer) == type && elementMember(writer, field) != null;
      return listed ? _partType(writer, name) : null;
    }
    final extensions = schemas.values.any(
      (s) => recordName(s) == type && elementMember(s, field) == 'name',
    );
    return extensions ? _partType(writer, name) : null;
  }

  static List<String> _order(Map<String, FieldState> fields, String field) {
    final value = fields[field]?.value;
    return value == null ? [] : orderOf(value);
  }

  /// The app's records come to hold the proposals of the sender [signer] as
  /// stopped, for the record [id] or for all (shares.md, section 18.4).
  Future<List<Uint8List>> stop(String signer, String? id) {
    final sender = _senderOf(signer)!;
    _stopped.add((sender.serial, id == null ? null : uuidKey(id)));
    return _sendDue();
  }

  /// The answer to a proposal reaches the device in the app's own records,
  /// from a sibling (shares.md, section 17.1).
  Future<List<Uint8List>> answeredProposal(
    String signer,
    String proposalId,
    String answer,
  ) {
    final sender = _senderOf(signer)!;
    final pid = uuidKey(proposalId) ?? '';
    if (_answers[(sender.serial, pid)] != 'ACCEPTED') {
      _answers[(sender.serial, pid)] = answer;
    }
    sender._proposals.remove(pid);
    return _sendDue();
  }

  /// The app's share records come to share the record [id] with the sender
  /// [signer], or no longer.
  Future<List<Uint8List>> share(String id, String signer, bool shared) {
    final sender = _senderOf(signer)!;
    final serials = _shares.putIfAbsent(uuidKey(id)!, () => {});
    if (shared) {
      serials.add(sender.serial);
    } else {
      serials.remove(sender.serial);
    }
    return _sendDue();
  }

  /// The app's records hold the record [id] as shared with the sender
  /// [signer], when a session begins.
  void holdShare(String id, String signer) => _shares
      .putIfAbsent(uuidKey(id)!, () => {})
      .add(_senderOf(signer)!.serial);

  /// The app's records hold the proposals of [signer] as stopped for [id],
  /// or for all records, when a session begins.
  void holdStop(String signer, String? id) => _stopped.add((
    _senderOf(signer)!.serial,
    id == null ? null : uuidKey(id),
  ));

  /// The app's records hold [answer] to the proposal [proposalId] of
  /// [signer], when a session begins.
  void holdAnswer(String signer, String proposalId, String answer) =>
      _answers[(_senderOf(signer)!.serial, uuidKey(proposalId) ?? '')] = answer;

  /// Whether each kept proposal is shown, once the session's records and
  /// shares are held.
  void showProposals() {
    for (final sender in _senders.values) {
      for (final MapEntry(key: pid, value: p)
          in sender._proposals.entries.toList()) {
        sender._proposals[pid] = _Proposal(
          p.message,
          p.record,
          p.day,
          shown: _shows(sender, p.record),
        );
      }
    }
  }

  /// The texts of every schema the device holds (section 7.3).
  List<String> get schemaTexts => {
    ..._schemas.values,
    for (final s in siblings) ..._offered[s]!.values,
  }.toList();

  /// Every kept proposal, as the bytes the device got.
  List<Uint8List> keptProposals() => [
    for (final sender in _senders.values)
      for (final pid in sender._proposals.keys.toList()..sort())
        sender._proposals[pid]!.message,
  ];

  /// Whether the device took the kept proposal [proposalId] of the sender
  /// [signer] the holding time ago or longer (shares.md, section 17.1).
  bool keptLong(String signer, String proposalId) {
    final p = _senderOf(signer)?._proposals[uuidKey(proposalId) ?? ''];
    return p != null && day - p.day >= holdingDays;
  }

  /// Drops the kept proposal [proposalId] of the sender [signer] without an
  /// answer (shares.md, section 15.4).
  void dropProposal(String signer, String proposalId) =>
      _senderOf(signer)?._proposals.remove(uuidKey(proposalId) ?? '');

  /// The kept proposals of the sender [signer], in the order of their ids,
  /// and the answers the app's records hold to its proposals.
  ({
    List<({String proposalId, String id, String hash, bool shown})> proposals,
    List<(String, String)> answers,
  })
  proposalsOf(String signer) {
    final sender = _senderOf(signer)!;
    final kept = [
      for (final pid in sender._proposals.keys.toList()..sort())
        for (final p in [sender._proposals[pid]!])
          (
            proposalId: _proposalBody(p.message)['proposal_id']! as String,
            id: _ids[p.record] ?? decodeMessage(p.message).record!.id,
            hash: shaOf(p.message),
            shown: _shows(sender, p.record),
          ),
    ];
    final answers = [
      for (final e in _answers.entries)
        if (e.key.$1 == sender.serial) (e.key.$2, e.value),
    ]..sort((a, b) => a.$1.compareTo(b.$1));
    return (proposals: kept, answers: answers);
  }

  /// Step 7 of section 19.5 for a record message whose version is equal to
  /// or below the receiver's version, in a `FORWARD` of [sibling] or from the
  /// sender itself: whether the device takes it all the same.
  bool _atOrBelow(
    OtherSender sender,
    String key,
    SenderLayer held,
    Kind kind,
    int version,
    Uint8List raw,
    String? text,
    Uint8List body,
    String? sibling,
  ) {
    final schema = text == null ? null : _schemaOf(text) as RecordSchema;
    final beside = held.beside;
    int? kase;
    if (version < held.version) {
      if (kind == Kind.data && !held.there) {
        if (beside == null || beside.version < version) {
          kase = 1;
        } else if (beside.version == version &&
            !sameBytes(raw, beside.message) &&
            _standsOver(raw, text, beside)) {
          kase = 4;
        } else if (sibling != null && version < beside.version) {
          _undeliver(sibling, beside.message);
        }
      } else if (sibling != null) {
        _undeliver(sibling, held.message);
      }
    } else if (kind == Kind.delete && held.there) {
      kase = 3;
    } else if (kind == Kind.withdraw && held.kind != Kind.withdraw) {
      kase = 5;
    } else if (kind == held.kind &&
        !sameBytes(raw, held.message) &&
        _standsOver(raw, text, held)) {
      kase = 2;
    }
    if (kase == null) return false;
    final Map<String, Uint8List> values;
    try {
      values = schema == null
          ? {}
          : _recordValues(schema, fingerprintOf(text!), body);
    } on _Reject {
      if (sibling != null) rethrow;
      return false;
    }
    if (text != null) {
      sender.schemas.putIfAbsent(fingerprintOf(text), () => text);
    }
    switch (kase) {
      case 1 || 4:
        held.beside = SenderLayer(
          schema?.fullName,
          version,
          raw,
          there: true,
          schema: text,
          values: values,
        );
      case 3:
        sender.records[key] = SenderLayer(
          held.type,
          version,
          raw,
          there: false,
        );
      case 5:
        sender.records[key] = SenderLayer(
          held.type,
          version,
          raw,
          there: false,
          beside: held.there ? held : held.beside,
        );
      default:
        sender.records[key] = held._replaced(raw, text, values);
    }
    return true;
  }

  /// Whether a record message with the id and version of the kept one, in
  /// other bytes, stands over it (section 20.1).
  bool _standsOver(Uint8List raw, String? text, SenderLayer kept) {
    final mine = text == null ? 0 : axtVersionOf(_schemaOf(text));
    final theirs = kept.schema == null
        ? 0
        : axtVersionOf(_schemaOf(kept.schema!));
    if (mine != theirs) return mine > theirs;
    return shaOf(raw).compareTo(shaOf(kept.message)) > 0;
  }

  // --- the answering device (sections 17.2, 22.2 and 24.2) ---

  /// A message of another app that reaches the device from that app itself,
  /// in a live connection or, with [file], in a file of that app; [text] is
  /// the writer schema of a `DATA`. What the device did with it: `taken`
  /// for a chain message, a manifest or a proposal, otherwise the outcome
  /// and the kept fields; and what it sends its siblings.
  Future<
    ({
      bool? taken,
      String? outcome,
      List<String> keptFields,
      List<Uint8List> sent,
    })
  >
  take(Uint8List m, String? text, {bool file = false}) async {
    final envelope = decodeMessage(m);
    final signer = _hex(envelope.sender);
    final kind = envelope.kind;
    if (kind == Kind.deviceAdd || kind == Kind.deviceRemove) {
      bool applied;
      try {
        applied = await _chainMessage(m, forwarded: false);
      } on _Reject {
        applied = false;
      }
      return (
        taken: applied,
        outcome: null,
        keptFields: <String>[],
        sent: await _sendDue(),
      );
    }
    final sender = _senderOf(signer)!;
    if (kind == Kind.manifest) {
      final taken = await _manifestOf(
        signer,
        envelope.body,
        m,
        null,
        live: !file,
      );
      return (
        taken: taken,
        outcome: null,
        keptFields: <String>[],
        sent: await _sendDue(),
      );
    }
    if (kind == Kind.proposal) {
      final (taken, sent) = await _takeProposal(m, sender);
      return (taken: taken, outcome: null, keptFields: <String>[], sent: sent);
    }
    final rec = envelope.record!;
    final key = uuidKey(rec.id)!;
    final version = rec.version;
    final held = sender.records[key];
    final Ref ref = (serial: sender.serial, key: key);
    var keptFields = <String>[];
    final String outcome;
    if (held != null && version <= held.version) {
      outcome = version == held.version ? 'DUPLICATE' : 'STALE';
      final case5 =
          kind == Kind.withdraw &&
          version == held.version &&
          held.kind != Kind.withdraw;
      _atOrBelow(
        sender,
        key,
        held,
        kind,
        version,
        m,
        text,
        envelope.body,
        null,
      );
      if (case5) {
        _ownerDecides(
          ref,
          sender.records[key]!,
          _layers[ref]?.state,
          onWithdraw,
        );
      }
    } else {
      final schema = text == null ? null : _schemaOf(text) as RecordSchema;
      final fp = text == null ? null : fingerprintOf(text);
      final values = schema == null
          ? <String, Uint8List>{}
          : _recordValues(schema, fp!, envelope.body);
      final layer = _layers[ref];
      final texts = {..._schemas, ...sender.schemas};
      if (fp != null) texts[fp] = text!;
      final own = layer?.state;
      _later.remove(ref);
      if (kind == Kind.data) {
        final answered = _answered_(values, fp!, own, texts);
        keptFields = answered.$2;
        outcome = answered.$1;
        _keepRecord(sender, rec, kind, schema?.fullName, m, text, values);
      } else {
        _keepRecord(sender, rec, kind, schema?.fullName, m, text, values);
        final choice = kind == Kind.withdraw ? onWithdraw : onDelete;
        final kept = _ownerDecides(ref, sender.records[key]!, own, choice);
        outcome = kept
            ? 'KEPT'
            : (kind == Kind.withdraw ? 'WITHDRAWN' : 'APPLIED');
      }
      if (outcome == 'KEPT') {
        _later[ref] = (
          signer: signer,
          id: rec.id,
          version: version,
          kind: kind,
        );
      }
    }
    if (!file) {
      _appAcks.putIfAbsent(signer, () => []).add({
        'id': rec.id,
        'version': version,
        'outcome': outcome,
        'receiver_version': sender.records[key]!.version,
        'kept_fields': keptFields,
      });
    }
    return (
      taken: null,
      outcome: outcome,
      keptFields: keptFields,
      sent: await _sendDue(),
    );
  }

  /// The outcome that the answering device reports for a `DATA` with a
  /// higher version than its receiver's version, and the names of the fields
  /// it kept (section 22.2; records.md, section 6), for a set that merges
  /// per field.
  (String, List<String>) _answered_(
    Map<String, Uint8List> values,
    String fp,
    SyncState? layer,
    Map<String, String> texts,
  ) {
    final own = ownerValues(layer);
    if (layer?.removal?.stands ?? false) return ('KEPT', <String>[]);
    final written = _schemaOf(texts[fp]!);
    final schemas = {for (final e in texts.entries) e.key: _schemaOf(e.value)};
    final kept = <String>[];
    for (final MapEntry(key: n, value: value) in values.entries) {
      if (elementMember(written, n) != null) {
        final over = {
          for (final e in own.entries)
            if (fieldOf(e.key) == n) e.key: e.value.value!,
        };
        final (sender, items) = ownerElements(
          written,
          n,
          value,
          over,
          own,
          schemas,
        );
        if (!_sameList(items, sender)) kept.add(n);
      } else if (own.containsKey(n) &&
          !_sameField(
            n,
            own[n]!.value!,
            _schemaOf(texts[_hex(own[n]!.schema)]!),
            value,
            written,
          )) {
        kept.add(n);
      }
    }
    return (kept.isEmpty ? 'APPLIED' : 'MERGED', kept);
  }

  static bool _sameList(List<Uint8List> a, List<Uint8List> b) =>
      a.length == b.length &&
      [for (var i = 0; i < a.length; i++) sameBytes(a[i], b[i])]
          .every((x) => x);

  static bool _sameField(
    String name,
    Uint8List a,
    Schema aSchema,
    Uint8List b,
    Schema bSchema,
  ) {
    final one = fieldNamed(aSchema, name);
    final other = fieldNamed(bSchema, name);
    if (one == null || other == null) return false;
    return sameValue(
      AvroCodec(writer: one.schema).decode(a),
      AvroCodec(writer: other.schema).decode(b),
    );
  }

  /// What the answering device does with the owner's changes when a
  /// `DELETE` or a `WITHDRAW` meets them (section 22.2): it sets a keep, or
  /// tidies the layer. Whether it set the keep.
  bool _ownerDecides(
    Ref ref,
    SenderLayer rec,
    SyncState? own,
    OnDelete choice,
  ) {
    final mine = ownerValues(own);
    if (mine.isEmpty || (own?.removal?.stands ?? false)) return false;
    if (choice != OnDelete.delete && rec.beside != null) {
      return _layerStep(ref, 'keep', {});
    }
    _layerStep(ref, 'discard', {for (final n in mine.keys) n: Uint8List(0)});
    return false;
  }

  void _layerMoved(Ref ref) {
    for (final s in siblings) {
      final kept = _keptOf(s, ref);
      if (kept._waiting) {
        kept
          .._waiting = false
          ..want = true
          .._unknowns = 0;
      }
    }
  }

  // --- what its user does to a received record (section 21.2) ---

  /// A change of the user to a record of the sender [signer]: `set`,
  /// `discard`, `delete`, `take_back`, `keep` or `give_up` (section 21.2).
  /// Whether the device makes it, and what it sends.
  Future<(bool, List<Uint8List>)> layerChange(
    String signer,
    String id,
    String action,
    Map<String, Uint8List> values,
  ) async {
    final sender = _senderOf(signer)!;
    final made = _layerStep(
      (serial: sender.serial, key: uuidKey(id)!),
      action,
      values,
    );
    return (made, made ? await _sendDue() : <Uint8List>[]);
  }

  bool _layerStep(Ref ref, String action, Map<String, Uint8List> values) {
    final sender = _senders[ref.serial]!;
    final rec = sender.records[ref.key];
    final layer = _layers[ref];
    final state = layer?.state ?? const SyncState({});
    if (action == 'keep' &&
        (rec == null ||
            rec.there ||
            rec.beside == null ||
            ownerValues(state).isEmpty)) {
      return false;
    }
    if (action == 'give_up' && (state.keep == null || state.keep!.givenUp)) {
      return false;
    }
    final r = (_draw(), _draw());
    if (!canBeginChange(_clock.nowMs, highest)) return false;
    final first = nextStamp(_clock.nowMs, highest, r.$1)!;
    final fields = {...state.fields};
    var removal = state.removal;
    var keep = state.keep;
    switch (action) {
      case 'set':
        String? fp;
        if (rec != null && rec.there && rec.schema != null) {
          fp = fingerprintOf(rec.schema!);
        } else if (rec?.beside?.schema != null) {
          fp = fingerprintOf(rec!.beside!.schema!);
        }
        for (final MapEntry(key: name, value: value) in values.entries) {
          var schema = fp == null ? fields[name]!.schema : _unhex(fp);
          if (isWithinPart(name)) {
            final own = ownExtension(keyOf(name)!, _schemaMap(_schemas));
            schema = _unhex(own!.$2);
          }
          fields[name] = FieldState(value, schema, first, key);
        }
        for (final name in values.keys.where(isWithinPart).toList()..sort()) {
          final field = fieldOf(name);
          final element = '$field/${keyOf(name)}';
          if (state.fields.containsKey(element) ||
              rec == null ||
              !rec.there ||
              rec.schema == null) {
            continue;
          }
          final writer = _schemaOf(rec.schema!);
          final senderParts = splitValue(writer, field, rec.values[field]!);
          final texts = _schemaMap({
            ..._schemas,
            ...sender.schemas,
            fingerprintOf(rec.schema!): rec.schema!,
          });
          final parts = {
            for (final e in fields.entries)
              if (e.key.startsWith('$element/')) e.key: e.value,
          };
          final item = withinExtension(
            Uint8List.sublistView(senderParts[element]!, 1),
            null,
            parts,
            texts,
          );
          fields[element] = FieldState(
            Uint8List.fromList([2, ...item]),
            _unhex(fingerprintOf(rec.schema!)),
            first,
            key,
          );
        }
      case 'discard':
        for (final name in values.keys) {
          fields[name] = FieldState(null, fields[name]!.schema, first, key);
        }
      case 'delete':
        removal = Removal(first, key);
      case 'take_back':
        removal = Removal(first, key, stands: false);
      case 'keep':
        final version = keep != null && keep.version > rec!.version
            ? keep.version
            : rec!.version;
        keep = Keep(first, key, version);
      default:
        keep = Keep(first, key, keep!.version, givenUp: true);
    }
    final second = nextStamp(_clock.nowMs, first, r.$2)!;
    highest = second;
    final next = SyncState(
      fields,
      removal: removal,
      stateStamp: second,
      keep: keep,
    );
    if (layer == null) {
      _layers[ref] = SetRecord(rec!.type!, next);
      sender.ids.putIfAbsent(ref.key, () => _idOf(ref));
    } else {
      layer.state = next;
    }
    _dueFor(ref, partsOf(next).difference(partsOf(state)));
    _layerMoved(ref);
    _laterAck(ref);
    return true;
  }

  Schemas _schemaMap(Map<String, String> texts) => {
    for (final e in texts.entries) e.key: _schemaOf(e.value),
  };

  void _laterAck(Ref ref) {
    final pending = _later[ref];
    if (pending == null) return;
    final rec = _senders[ref.serial]!.records[ref.key];
    final layer = _layers[ref];
    if (rec == null || rec.version != pending.version || layer == null) {
      _later.remove(ref);
      return;
    }
    final state = layer.state;
    final taken = pending.kind == Kind.data
        ? state.removal != null && !state.removal!.stands
        : state.keep != null && state.keep!.givenUp;
    if (!taken) return;
    _later.remove(ref);
    _appAcks.putIfAbsent(pending.signer, () => []).add({
      'id': pending.id,
      'version': pending.version,
      'outcome': pending.kind == Kind.withdraw ? 'WITHDRAWN' : 'APPLIED',
      'receiver_version': pending.version,
      'kept_fields': <String>[],
    });
  }

  /// The user forgets the sender [signer] (keys.md, section 3.4; sync.md,
  /// section 20.5): the device discards its kept messages and layers, and
  /// keeps its removed keys as refused keys.
  void forget(String signer) {
    final sender = _senderOf(signer)!;
    final known = _keys(sender);
    final serial = sender.serial;
    _book.senders.remove(known);
    _book.refused.addAll(known.removed);
    _forgotten.add((
      origin: sender.first,
      current: [...known.current],
      removed: [...known.removed],
    ));
    _senders.remove(serial);
    _layers.removeWhere((ref, _) => ref.serial == serial);
    _later.removeWhere((ref, _) => ref.serial == serial);
    _kept.removeWhere((k, _) => k.$2.serial == serial);
    final keys = {...known.current, ...known.removed};
    _early.removeWhere((e) => keys.contains(e.signer));
    final keptNow = _keptHashes();
    for (final s in siblings) {
      _sent[s]!.removeWhere((_, v) => v.$3.serial == serial);
      _left[s]!.removeWhere((ref) => ref.serial == serial);
      _forwards[s]!.removeWhere((_, v) => v.serial == serial);
      for (final table in [
        _fdelivered,
        _fsettled,
        _fgone,
        _frefused,
        _fretried,
      ]) {
        table[s]!.retainAll(keptNow);
      }
    }
  }

  // --- what the device holds ---

  /// The refused keys, sorted.
  List<String> get refusedKeys => [..._book.refused]..sort();

  /// The forgotten senders, the keys sorted, in the order of their origin.
  List<({String origin, List<String> current, List<String> removed})>
  get forgotten => [
    for (final f in _forgotten)
      (
        origin: f.origin,
        current: [...f.current]..sort(),
        removed: [...f.removed]..sort(),
      ),
  ]..sort((a, b) => a.origin.compareTo(b.origin));

  /// The senders the user forgot, when a session begins.
  void holdForgotten(
    String origin,
    List<String> current,
    List<String> removed,
  ) => _forgotten.add((origin: origin, current: current, removed: removed));

  /// The open requests: the id of each, by sibling.
  Map<String, String> get openRequests => {
    for (final s in _requests.keys.toList()..sort()) s: _requests[s]!.$1,
  };

  /// The device's own offers that stand accepted toward [sibling] when a
  /// session begins.
  void holdAccepted(String sibling, Iterable<String> fps) =>
      _accepted[sibling]!.addAll(fps);

  /// What the device keeps for [sibling] about the record or layer [ref].
  SiblingRecord siblingRecord(String sibling, Ref ref) =>
      _kept[(sibling, ref)] ?? SiblingRecord();

  /// Whether the device must not send a `DATA` of [held] to another app
  /// because it holds a field state of unknown age of it while a request of
  /// its own is open (sections 5.1 and 12.1).
  bool heldBack(SetRecord held) {
    final unknown = held.state.fields.values.any((f) => f.stamp == -1);
    final asked = _asked;
    final waiting = _requests.isNotEmpty && !_answered && asked != null;
    return unknown && waiting && day - asked < holdingDays;
  }

  /// The known sender of [signer], with its keys, or null.
  ({
    OtherSender sender,
    List<String> current,
    List<String> removed,
    List<({String hash, List<String> delivered})> kept,
  })?
  senderInfo(String signer) {
    final sender = _senderOf(signer);
    if (sender == null) return null;
    final keys = _keys(sender);
    return (
      sender: sender,
      current: [...keys.current]..sort(),
      removed: [...keys.removed]..sort(),
      kept: [
        for (final (raw, _) in sender.kept())
          (
            hash: shaOf(raw),
            delivered: [
              for (final s in siblings.toList()..sort())
                if (_fdelivered[s]!.contains(shaOf(raw))) s,
            ],
          ),
      ],
    );
  }

  /// The sender's layer of the record [id] of the sender with the key
  /// [signer], or null.
  SenderLayer? senderLayer(String signer, String id) =>
      _senderOf(signer)?.records[uuidKey(id) ?? ''];

  /// The states of the owner's layers, by the key by which the device
  /// first knew each sender and the id of the record.
  Map<(String, String), SyncState> get ownerLayers => {
    for (final MapEntry(:key, :value) in _layers.entries)
      (_senders[key.serial]!.first, _idOf(key)): value.state,
  };

  /// The owner's layer of the record [id] of [sender], or null.
  SetRecord? layerOf(OtherSender sender, String id) =>
      _layers[(serial: sender.serial, key: uuidKey(id) ?? '')];

  /// What the device shows of the record [id] of [sender] (section 22.1).
  ({Shown record, Map<String, ShownValue> fields}) shownOf(
    OtherSender sender,
    String id,
  ) {
    final key = uuidKey(id) ?? '';
    final rec = sender.records[key];
    final layer = _layers[(serial: sender.serial, key: key)];
    final texts = <String, String>{...knownSchemas, ..._schemas};
    final fp = rec?.schema == null ? null : fingerprintOf(rec!.schema!);
    if (fp != null) texts[fp] = rec!.schema!;
    final b = rec?.beside;
    final besideFp = b?.schema == null ? null : fingerprintOf(b!.schema!);
    if (besideFp != null) texts[besideFp] = b!.schema!;
    return shown(
      data: rec != null && rec.there
          ? (values: rec.values, schema: fp == null ? Uint8List(8) : _unhex(fp))
          : null,
      tombstone: rec != null && !rec.there ? rec.version : null,
      beside: besideFp == null
          ? null
          : (values: b!.values, schema: _unhex(besideFp)),
      layer: layer?.state,
      schemas: _schemaMap(texts),
    );
  }
}

/// The type of the value of a field state: a field's own type, the order
/// part of a list merged per element, or one of its element parts (sync.md,
/// section 25.2).
final class _PartType {
  _PartType(Schema this.valueSchema) : member = null, _element = false;

  _PartType.order() : valueSchema = null, member = null, _element = false;

  _PartType.element(Schema this.valueSchema, String this.member)
    : _element = true;

  /// The schema of a value that is not null; null for an order part.
  final Schema? valueSchema;

  /// For an element part, the member that keys the elements.
  final String? member;

  final bool _element;

  /// The decoded value; throws for bytes that are no value of the type.
  Object? decode(Uint8List bytes) {
    final schema = valueSchema;
    if (schema == null) return orderOf(bytes);
    if (!_element) return AvroCodec(writer: schema).decode(bytes);
    final (branch, at) = readLong(bytes, 0);
    if (branch == 0 && at == bytes.length) return null;
    if (branch != 1) throw const FormatException('no branch of the union');
    return AvroCodec(writer: schema).decode(Uint8List.sublistView(bytes, at));
  }
}

// --- the codec of a snapshot (SetDevice.snapshot) ---

Iterable<MapEntry<String, Object?>> _entries(Object? json) =>
    (json! as Map<String, Object?>).entries;

List<String> _stringsOf(Object? json) => [
  for (final s in json! as List<Object?>) s! as String,
];

Map<String, String> _textsOf(Object? json) => {
  for (final e in _entries(json)) e.key: e.value! as String,
};

Map<String, List<String>> _setsJson(Map<String, Set<String>> sets) => {
  for (final e in sets.entries) e.key: [...e.value],
};

Map<String, Set<String>> _setsOf(Object? json) => {
  for (final e in _entries(json)) e.key: {..._stringsOf(e.value)},
};

/// The acknowledgement entries kept for each sibling or app, with the types
/// the encoder of an `ACK` expects.
Map<String, List<Map<String, Object?>>> _acksOf(Object? json) => {
  for (final e in _entries(json))
    e.key: [
      for (final entry in e.value! as List<Object?>)
        {
          for (final f in _entries(entry))
            f.key: f.value is List ? _stringsOf(f.value) : f.value,
        },
    ],
};

List<Object?> _refJson(Ref ref) => [ref.serial, ref.key];

Ref _refOf(Object? json) {
  final l = json! as List<Object?>;
  return (serial: l[0]! as int, key: l[1]! as String);
}

String? _hexOrNull(Uint8List? bytes) => bytes == null ? null : _hex(bytes);

Uint8List? _unhexOrNull(Object? json) =>
    json == null ? null : _unhex(json as String);

List<Object?> _fieldJson(FieldState f) => [
  _hexOrNull(f.value),
  _hex(f.schema),
  f.stamp,
  _hex(f.device),
];

FieldState _fieldOf(Object? json) {
  final l = json! as List<Object?>;
  return FieldState(
    _unhexOrNull(l[0]),
    _unhex(l[1]! as String),
    l[2]! as int,
    _unhex(l[3]! as String),
  );
}

List<Object?>? _removalJson(Removal? r) =>
    r == null ? null : [r.stamp, _hex(r.device), r.stands];

Removal? _removalOf(Object? json) {
  if (json == null) return null;
  final l = json as List<Object?>;
  return Removal(l[0]! as int, _unhex(l[1]! as String), stands: l[2]! as bool);
}

List<Object?>? _keepJson(Keep? k) =>
    k == null ? null : [k.stamp, _hex(k.device), k.version, k.givenUp];

Keep? _keepOf(Object? json) {
  if (json == null) return null;
  final l = json as List<Object?>;
  return Keep(
    l[0]! as int,
    _unhex(l[1]! as String),
    l[2]! as int,
    givenUp: l[3]! as bool,
  );
}

Map<String, Object?> _stateJson(SyncState s) => {
  'fields': [
    for (final e in s.fields.entries) [e.key, _fieldJson(e.value)],
  ],
  'removal': _removalJson(s.removal),
  'state_stamp': s.stateStamp,
  'keep': _keepJson(s.keep),
};

SyncState _stateOf(Object? json) {
  final v = json! as Map<String, Object?>;
  return SyncState(
    {
      for (final f in (v['fields']! as List<Object?>).cast<List<Object?>>())
        f[0]! as String: _fieldOf(f[1]),
    },
    removal: _removalOf(v['removal']),
    stateStamp: v['state_stamp'] as int?,
    keep: _keepOf(v['keep']),
  );
}

/// A part of a state as [partsOf] gives it: a named field state, a removal
/// or a keep, tagged by which it is.
List<Object?> _partJson(Object part) => switch (part) {
  (String name, FieldState f) => ['field', name, _fieldJson(f)],
  Removal() => ['removal', _removalJson(part)],
  Keep() => ['keep', _keepJson(part)],
  _ => throw StateError('no part of a state: $part'),
};

Object _partOf(Object? json) {
  final l = json! as List<Object?>;
  return switch (l[0]) {
    'field' => (l[1]! as String, _fieldOf(l[2])),
    'removal' => _removalOf(l[1])!,
    'keep' => _keepOf(l[1])!,
    _ => throw FormatException('no part of a state: ${l[0]}'),
  };
}

Map<String, Object?> _setRecordJson(SetRecord r) => {
  'type': r.type,
  'state': _stateJson(r.state),
  'sibling_stamp': r.siblingStamp,
  'to_pass': r.toPass,
  'incomplete': r.incomplete,
  'restored': r.restored,
  'unstamped': [
    for (final e in r.unstamped.entries) [e.key, _fieldJson(e.value)],
  ],
};

SetRecord _setRecordOf(Object? json) {
  final v = json! as Map<String, Object?>;
  return SetRecord(
      v['type']! as String,
      _stateOf(v['state']),
      siblingStamp: v['sibling_stamp'] as int?,
      toPass: v['to_pass'] as int?,
      incomplete: v['incomplete']! as bool,
    )
    ..restored = v['restored']! as bool
    ..unstamped = {
      for (final f in (v['unstamped']! as List<Object?>).cast<List<Object?>>())
        f[0]! as String: _fieldOf(f[1]),
    };
}

Map<String, Object?> _contentJson(_Content c) => {
  'whole': c.whole,
  'removal': _removalJson(c.removal),
  'fields': [
    for (final (name, f) in c.fields) [name, _fieldJson(f)],
  ],
  'keep': _keepJson(c.keep),
};

_Content _contentOf(Object? json) {
  final v = json! as Map<String, Object?>;
  return _Content(v['whole']! as bool, _removalOf(v['removal']), {
    for (final f in (v['fields']! as List<Object?>).cast<List<Object?>>())
      (f[0]! as String, _fieldOf(f[1])),
  }, _keepOf(v['keep']));
}

Map<String, Object?> _siblingRecordJson(SiblingRecord k) => {
  'known': k.known,
  'delivered': [for (final p in k.delivered) _partJson(p)],
  'last': k._last == null ? null : [k._last!.$1, _contentJson(k._last!.$2)],
  'flight': k._flight == null ? null : [k._flight!.$1, k._flight!.$2],
  'want': k.want,
  'settled': k._settled,
  'barred': k._barred,
  'fresh': k._fresh,
  'waiting': k._waiting,
  'unknowns': k._unknowns,
};

SiblingRecord _siblingRecordOf(Object? json) {
  final v = json! as Map<String, Object?>;
  final last = v['last'] as List<Object?>?;
  final flight = v['flight'] as List<Object?>?;
  return SiblingRecord(
      known: v['known']! as bool,
      delivered: {for (final p in v['delivered']! as List<Object?>) _partOf(p)},
      want: v['want']! as bool,
    )
    .._last = last == null ? null : (last[0]! as int, _contentOf(last[1]))
    .._flight = flight == null
        ? null
        : (flight[0]! as String, flight[1]! as int)
    .._settled = v['settled'] as int?
    .._barred = v['barred']! as bool
    .._fresh = v['fresh']! as bool
    .._waiting = v['waiting']! as bool
    .._unknowns = v['unknowns']! as int;
}

Map<String, Object?> _layerJson(SenderLayer l) => {
  'type': l.type,
  'version': l.version,
  'there': l.there,
  'message': _hex(l.message),
  'schema': l.schema,
  'values': {for (final e in l.values.entries) e.key: _hex(e.value)},
  'beside': l.beside == null ? null : _layerJson(l.beside!),
};

SenderLayer? _layerOf(Object? json) {
  if (json == null) return null;
  final v = json as Map<String, Object?>;
  return SenderLayer(
    v['type'] as String?,
    v['version']! as int,
    _unhex(v['message']! as String),
    there: v['there']! as bool,
    schema: v['schema'] as String?,
    values: {
      for (final e in _entries(v['values'])) e.key: _unhex(e.value! as String),
    },
    beside: _layerOf(v['beside']),
  );
}

Map<String, Object?> _otherSenderJson(OtherSender s) => {
  'serial': s.serial,
  'first': s.first,
  'chain': [for (final m in s.chain) _hex(m)],
  'manifests': {
    for (final e in s.manifests.entries) e.key: [e.value.$1, _hex(e.value.$2)],
  },
  'records': {for (final e in s.records.entries) e.key: _layerJson(e.value)},
  'ids': s.ids,
  'schemas': s.schemas,
  'live': [...s.live],
  'known_by': s.knownBy == null ? null : [...s.knownBy!],
  'proposals': {
    for (final e in s._proposals.entries)
      e.key: [
        _hex(e.value.message),
        e.value.record,
        e.value.day,
        e.value.shown,
      ],
  },
};

OtherSender _otherSenderOf(Object? json) {
  final v = json! as Map<String, Object?>;
  final knownBy = v['known_by'];
  final sender = OtherSender(v['serial']! as int, v['first']! as String)
    ..knownBy = knownBy == null ? null : {..._stringsOf(knownBy)};
  sender.chain.addAll([
    for (final m in v['chain']! as List<Object?>) _unhex(m! as String),
  ]);
  for (final e in _entries(v['manifests'])) {
    final l = e.value! as List<Object?>;
    sender.manifests[e.key] = (l[0]! as int, _unhex(l[1]! as String));
  }
  for (final e in _entries(v['records'])) {
    sender.records[e.key] = _layerOf(e.value)!;
  }
  sender.ids.addAll(_textsOf(v['ids']));
  sender.schemas.addAll(_textsOf(v['schemas']));
  sender.live.addAll(_stringsOf(v['live']));
  for (final e in _entries(v['proposals'])) {
    final l = e.value! as List<Object?>;
    sender._proposals[e.key] = _Proposal(
      _unhex(l[0]! as String),
      l[1]! as String,
      l[2]! as int,
      shown: l[3]! as bool,
    );
  }
  return sender;
}
