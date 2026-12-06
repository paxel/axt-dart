/// The state of a record on the devices of a set: stamps, field states, the
/// merge, a device's own changes and what it shows of a received record (AXT
/// `spec/sync.md`, sections 2 to 5, 21.1, 22.1 and 25).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:avro/avro.dart';

import 'limits.dart';

/// The largest long, the highest stamp there is (sync.md, section 2.1).
const int maxStamp = 0x7fffffffffffffff;

/// The highest random part of a stamp (sync.md, section 2.2).
const int maxRandomPart = 32767;

/// The base of a stamp after [highest] at the clock [nowMs], or null where
/// it is above the largest long (sync.md, section 2.2), worked out without
/// a number above the largest long.
int? _base(int nowMs, int highest) {
  if (nowMs > highest >> 16) {
    // The clock leads; its product alone is above the largest long from
    // 2^47 on.
    return nowMs >= 1 << 47 ? null : nowMs << 16;
  }
  return highest == maxStamp ? null : highest + 1;
}

/// The next stamp of a device whose highest stamp is [highest], at the clock
/// [nowMs] and with the random part [r], or null where there is none
/// (sync.md, sections 2.1 to 2.3).
int? nextStamp(int nowMs, int highest, int r) {
  final base = _base(nowMs, highest);
  return base != null && base <= maxStamp - maxRandomPart ? base + r : null;
}

/// Whether a device may begin a change, which takes two stamps (sync.md,
/// section 2.3).
bool canBeginChange(int nowMs, int highest) {
  final base = _base(nowMs, highest);
  return base != null && base <= maxStamp - 65535;
}

/// 1 if [a] is higher than [b] as unsigned bytes from the first byte on, -1
/// if lower and 0 if equal; bytes that are the beginning of the others are
/// the lower ones (sync.md, section 4.1, rules 2 and 3).
int compareBytes(List<int> a, List<int> b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    if (a[i] != b[i]) return a[i] > b[i] ? 1 : -1;
  }
  return a.length.compareTo(b.length).sign;
}

/// Whether [a] and [b] hold the same bytes.
bool sameBytes(List<int>? a, List<int>? b) =>
    a == null ? b == null : b != null && compareBytes(a, b) == 0;

int _hashBytes(List<int>? bytes) => bytes == null ? 0 : Object.hashAll(bytes);

/// The state of one field, or of one part of a list merged per element
/// (sync.md, sections 3.1 and 25.2).
final class FieldState {
  const FieldState(this.value, this.schema, this.stamp, this.device);

  /// The value in Avro binary encoding, with the type of the field; null
  /// only in an owner's layer, for a change the owner discarded (section
  /// 21.1).
  final Uint8List? value;

  /// The fingerprint of the writer schema the value was written with.
  final Uint8List schema;

  /// The stamp: 0 for a field never stamped, -1 for one of unknown age
  /// (sections 3.4 and 4.6).
  final int stamp;

  /// The key of the device that stamped it.
  final Uint8List device;

  @override
  bool operator ==(Object other) =>
      other is FieldState &&
      other.stamp == stamp &&
      sameBytes(other.value, value) &&
      sameBytes(other.schema, schema) &&
      sameBytes(other.device, device);

  @override
  int get hashCode => Object.hash(
    stamp,
    _hashBytes(value),
    _hashBytes(schema),
    _hashBytes(device),
  );
}

/// The removal of a record (sync.md, section 3.2).
final class Removal {
  const Removal(this.stamp, this.device, {this.stands = true});

  final int stamp;

  final Uint8List device;

  /// False for a removal that was taken back.
  final bool stands;

  @override
  bool operator ==(Object other) =>
      other is Removal &&
      other.stamp == stamp &&
      other.stands == stands &&
      sameBytes(other.device, device);

  @override
  int get hashCode => Object.hash(stamp, stands, _hashBytes(device));
}

/// The keep of an owner's layer (sync.md, section 21.1): the owner keeps the
/// record against a deletion by its sender whose version is not above
/// [version], or, with [givenUp], has given that keeping up.
final class Keep {
  const Keep(this.stamp, this.device, this.version, {this.givenUp = false});

  final int stamp;

  final Uint8List device;

  final int version;

  final bool givenUp;

  @override
  bool operator ==(Object other) =>
      other is Keep &&
      other.stamp == stamp &&
      other.version == version &&
      other.givenUp == givenUp &&
      sameBytes(other.device, device);

  @override
  int get hashCode => Object.hash(stamp, version, givenUp, _hashBytes(device));
}

/// The state of a record on a device (sync.md, section 3), or of an owner's
/// layer of a received record (section 21.1), which alone holds a [keep].
final class SyncState {
  const SyncState(this.fields, {this.removal, this.stateStamp, this.keep});

  /// The field states, by the name of the field or of the part.
  final Map<String, FieldState> fields;

  final Removal? removal;

  /// Null where the device could take none (section 2.3).
  final int? stateStamp;

  final Keep? keep;

  /// Whether the record is deleted in this state (section 4.3).
  bool get deleted => isDeleted(fields, removal);

  /// The same state with the state stamp [stamp].
  SyncState withStateStamp(int? stamp) =>
      SyncState(fields, removal: removal, stateStamp: stamp, keep: keep);
}

/// Whether [a] is later than [b] by its stamp and device key (sync.md,
/// section 4.1, rules 1 and 2), the whole order between a removal and a
/// field state (section 4.3).
bool laterByStamp(
  int aStamp,
  List<int> aDevice,
  int bStamp,
  List<int> bDevice,
) {
  if (aStamp != bStamp) return aStamp > bStamp;
  return compareBytes(aDevice, bDevice) > 0;
}

/// Whether the field state [a] is later than [b] (sync.md, section 4.1,
/// rules 1 to 3; section 21.1 for a null value).
bool laterField(FieldState a, FieldState b) {
  if (a.stamp != b.stamp || !sameBytes(a.device, b.device)) {
    return laterByStamp(a.stamp, a.device, b.stamp, b.device);
  }
  final av = a.value;
  final bv = b.value;
  if (!sameBytes(av, bv)) {
    if (av == null || bv == null) return bv == null;
    return compareBytes(av, bv) > 0;
  }
  return compareBytes(a.schema, b.schema) > 0;
}

/// Whether the removal [a] is later than [b] (sync.md, section 4.2).
bool laterRemoval(Removal a, Removal b) {
  if (a.stamp != b.stamp || !sameBytes(a.device, b.device)) {
    return laterByStamp(a.stamp, a.device, b.stamp, b.device);
  }
  return a.stands && !b.stands;
}

/// Whether the keep [a] is later than [b] (sync.md, section 21.1).
bool laterKeep(Keep a, Keep b) {
  if (a.version != b.version) return a.version > b.version;
  if (a.stamp != b.stamp) return a.stamp > b.stamp;
  if (!sameBytes(a.device, b.device)) {
    return compareBytes(a.device, b.device) > 0;
  }
  return a.givenUp && !b.givenUp;
}

/// Whether a record whose state holds [fields] and [removal] is deleted: a
/// removal that stands and is later than every field state (sync.md,
/// section 4.3).
bool isDeleted(Map<String, FieldState> fields, Removal? removal) =>
    removal != null &&
    removal.stands &&
    fields.values.every(
      (f) => laterByStamp(removal.stamp, removal.device, f.stamp, f.device),
    );

/// The merge of two states (sync.md, sections 4.1 and 4.2; section 21.1 for
/// the keep).
final class Merged {
  const Merged(
    this.fields,
    this.removal,
    this.keep, {
    required this.otherStands,
    required this.removalTaken,
    required this.keepTaken,
  });

  final Map<String, FieldState> fields;

  final Removal? removal;

  final Keep? keep;

  /// For each field name, whether the other state's field state stands.
  final Map<String, bool> otherStands;

  /// Whether the removal comes from the other state.
  final bool removalTaken;

  /// Whether the keep comes from the other state.
  final bool keepTaken;

  /// Whether the device took anything of the other state.
  bool get took =>
      removalTaken || keepTaken || otherStands.values.any((other) => other);
}

/// Merges [other] into [own], the state of a device, or null for a device
/// that holds no state of the record (sync.md, sections 4.1 and 4.2).
Merged merge(SyncState? own, SyncState other) {
  final mine = own?.fields ?? const <String, FieldState>{};
  final names = {...mine.keys, ...other.fields.keys}.toList()..sort();
  final fields = <String, FieldState>{};
  final stands = <String, bool>{};
  for (final name in names) {
    final a = mine[name];
    final b = other.fields[name];
    final takes = a == null || (b != null && laterField(b, a));
    stands[name] = takes;
    fields[name] = takes ? b! : a;
  }
  var removal = own?.removal;
  final otherRemoval = other.removal;
  final removalTaken =
      otherRemoval != null &&
      (removal == null || laterRemoval(otherRemoval, removal));
  if (removalTaken) removal = otherRemoval;
  var keep = own?.keep;
  final otherKeep = other.keep;
  final keepTaken =
      otherKeep != null && (keep == null || laterKeep(otherKeep, keep));
  if (keepTaken) keep = otherKeep;
  return Merged(
    fields,
    removal,
    keep,
    otherStands: stands,
    removalTaken: removalTaken,
    keepTaken: keepTaken,
  );
}

/// The highest stamp of a state: of its field states, its removal, its keep
/// and its state stamp; 0 without one (sync.md, section 4.4, step 1).
int seenIn(SyncState state) {
  var top = 0;
  for (final f in state.fields.values) {
    if (f.stamp > top) top = f.stamp;
  }
  for (final stamp in [
    state.removal?.stamp,
    state.keep?.stamp,
    state.stateStamp,
  ]) {
    if (stamp != null && stamp > top) top = stamp;
  }
  return top;
}

/// The version to pass that a device keeps for a record: dropped as soon as
/// its state stamp of the record is above it (sync.md, section 5.3).
int? keptToPass(int? toPass, int? stateStamp) =>
    toPass != null && stateStamp != null && stateStamp > toPass ? null : toPass;

/// What a device holds after a merge (sync.md, section 4.4).
final class DeviceMerge {
  const DeviceMerge(
    this.state,
    this.merged,
    this.highest,
    this.siblingStamp,
    this.toPass,
  );

  /// The state after the merge, with the state stamp the device holds for
  /// it.
  final SyncState state;

  final Merged merged;

  final int highest;

  /// The highest state stamp of the record seen from a sibling.
  final int? siblingStamp;

  final int? toPass;
}

/// Sections 4.1 to 4.4 of sync.md on one device: the merge of [other] into
/// [own], the stamps counted as seen, and the state stamp: a new one if the
/// device took something or held no state, its own otherwise, and null
/// where it needs one and can take none.
DeviceMerge deviceMerge(
  SyncState? own,
  SyncState other, {
  required int nowMs,
  required int highest,
  required int r,
  int? siblingStamp,
  int? toPass,
}) {
  final m = merge(own, other);
  var top = highest > seenIn(other) ? highest : seenIn(other);
  final otherStamp = other.stateStamp;
  if (otherStamp != null) {
    siblingStamp = siblingStamp == null || otherStamp > siblingStamp
        ? otherStamp
        : siblingStamp;
  }
  if (own != null && !m.took) {
    return DeviceMerge(
      SyncState(
        m.fields,
        removal: m.removal,
        stateStamp: own.stateStamp,
        keep: m.keep,
      ),
      m,
      top,
      siblingStamp,
      keptToPass(toPass, own.stateStamp),
    );
  }
  final stamp = nextStamp(nowMs, top, r);
  if (stamp != null) top = stamp;
  return DeviceMerge(
    SyncState(m.fields, removal: m.removal, stateStamp: stamp, keep: m.keep),
    m,
    top,
    siblingStamp,
    keptToPass(toPass, stamp),
  );
}

/// A device's own change of a record (sync.md, section 3.5).
enum ChangeAction { create, set, delete, takeBack }

/// The result of a change.
final class Changed {
  const Changed(this.made, this.state, this.highest, this.toPass);

  /// False where the device must not begin the change (section 2.3).
  final bool made;

  final SyncState? state;

  final int highest;

  final int? toPass;
}

/// One change of sync.md, section 3.5, by the device [device], which writes
/// with the schema [schema]: [values] are the values of every field of a
/// record that is created, or those a `set` gives. The first stamp is taken
/// at [nowMs], the state stamp at [nowMsState], with the random parts [r].
Changed change(
  SyncState? state, {
  required Uint8List device,
  required ChangeAction action,
  required Map<String, Uint8List> values,
  required Uint8List schema,
  required int nowMs,
  required int nowMsState,
  required int highest,
  required (int, int) r,
  int? toPass,
}) {
  if (!canBeginChange(nowMs, highest)) {
    return Changed(false, state, highest, toPass);
  }
  final first = nextStamp(nowMs, highest, r.$1)!;
  final fields = {...?state?.fields};
  var removal = state?.removal;
  switch (action) {
    case ChangeAction.create || ChangeAction.set:
      for (final entry in values.entries) {
        fields[entry.key] = FieldState(entry.value, schema, first, device);
      }
    case ChangeAction.delete:
      removal = Removal(first, device);
    case ChangeAction.takeBack:
      removal = Removal(first, device, stands: false);
  }
  final second = nextStamp(nowMsState, first, r.$2);
  return Changed(
    true,
    SyncState(fields, removal: removal, stateStamp: second),
    second ?? first,
    keptToPass(toPass, second),
  );
}

/// What an installation that counted does when it begins to stamp, with the
/// records it deleted while it counted (sync.md, section 2.4): one stamp for
/// each, in their order, for a removal that stands with its own key; the
/// counted version stays in the place of the state stamp. Not begun where it
/// can take no stamp for this, and the states stay as they were.
({bool begun, List<SyncState> states, int highest}) beginStamping(
  Uint8List device,
  List<SyncState> states, {
  required int nowMs,
  required int highest,
  required List<int> r,
}) {
  final out = <SyncState>[];
  var top = highest;
  for (var i = 0; i < states.length; i++) {
    final stamp = nextStamp(nowMs, top, r[i]);
    if (stamp == null) return (begun: false, states: states, highest: highest);
    top = stamp;
    out.add(
      SyncState(
        states[i].fields,
        removal: Removal(stamp, device),
        stateStamp: states[i].stateStamp,
      ),
    );
  }
  return (begun: true, states: out, highest: top);
}

/// The kind of a record message toward other apps.
enum MessageKind { data, delete }

/// The field of a field state's name, the part before the first `/`
/// (sync.md, section 25.2).
String fieldOf(String name) {
  final slash = name.indexOf('/');
  return slash < 0 ? name : name.substring(0, slash);
}

/// The kind and the version of the record message that a device which holds
/// the record whole writes for [state] with a writer schema of the version
/// [writerVersion] that has the fields [writerFields], [versions] giving
/// the version of the schema a fingerprint names, by its hexadecimal text
/// (sync.md, section 5.1). Null for a state without a state stamp, and for
/// a record that is there with a stamped field state of a later version of
/// the type whose field the writer schema lacks.
({MessageKind kind, int version})? recordMessage(
  SyncState state, {
  required Set<String> writerFields,
  required int writerVersion,
  required int Function(Uint8List fingerprint) versionOf,
}) {
  final stamp = state.stateStamp;
  if (stamp == null) return null;
  if (state.deleted) return (kind: MessageKind.delete, version: stamp);
  for (final entry in state.fields.entries) {
    final f = entry.value;
    if (!writerFields.contains(fieldOf(entry.key)) &&
        f.stamp >= 1 &&
        versionOf(f.schema) > writerVersion) {
      return null;
    }
  }
  return (kind: MessageKind.data, version: stamp);
}

/// What a device does after `STALE` with another app's [receiverVersion]
/// (sync.md, section 5.3): its highest stamp, whether it stamps from then
/// on, the version to pass it keeps, and the new state stamp under which it
/// sends the record's current state at once, or null.
({int highest, bool stamps, int? toPass, int? resend}) stale({
  required int receiverVersion,
  required int? stateStamp,
  required int? siblingStamp,
  required int? toPass,
  required bool counted,
  required bool sibling,
  required bool maySend,
  required int nowMs,
  required int highest,
  required int r,
}) {
  final top = highest > receiverVersion ? highest : receiverVersion;
  final own = stateStamp ?? 0;
  final theirs = siblingStamp ?? 0;
  if (receiverVersion <= (own > theirs ? own : theirs)) {
    return (highest: top, stamps: !counted, toPass: toPass, resend: null);
  }
  final pass = toPass != null && toPass > receiverVersion
      ? toPass
      : receiverVersion;
  final stamp = sibling || !maySend ? null : nextStamp(nowMs, top, r);
  if (stamp == null) {
    return (highest: top, stamps: true, toPass: pass, resend: null);
  }
  return (highest: stamp, stamps: true, toPass: null, resend: stamp);
}

/// What a device with siblings does once it has, after the `STALE`, merged
/// the record with every other current device of its set, or waited for
/// them (sync.md, section 5.3): the new state stamp under which it sends the
/// record again, or null; the version to pass it keeps; its highest stamp.
({int? resend, int? toPass, int highest}) passVersion({
  required int stateStamp,
  required int toPass,
  required bool maySend,
  required int nowMs,
  required int highest,
  required int r,
}) {
  if (stateStamp > toPass) {
    return (resend: null, toPass: null, highest: highest);
  }
  final stamp = maySend ? nextStamp(nowMs, highest, r) : null;
  if (stamp == null) return (resend: null, toPass: toPass, highest: highest);
  return (resend: stamp, toPass: null, highest: stamp);
}

/// The version of a withdrawal, or of a sharing again with [shareAgain], by
/// a device that stamps, after it has counted the versions of the recorded
/// [withdrawals] as seen (shares.md, sections 3.2 and 6.2): the stamp or
/// null, the state stamp after it, which only a sharing again changes, and
/// the highest stamp.
({int? version, int? stateStamp, int highest}) withdrawalStamp({
  required bool shareAgain,
  required int? stateStamp,
  required List<int> withdrawals,
  required int nowMs,
  required int highest,
  required int r,
}) {
  var top = highest;
  for (final w in withdrawals) {
    if (w > top) top = w;
  }
  final version = nextStamp(nowMs, top, r);
  return (
    version: version,
    stateStamp: shareAgain && version != null ? version : stateStamp,
    highest: version ?? top,
  );
}

// --- values in Avro binary encoding ---------------------------------------

/// Reads a long in Avro's zig-zag encoding from [data] at [offset]: the
/// value and the offset after it. Throws [FormatException] for bytes that
/// end too soon.
(int, int) readLong(List<int> data, int offset) {
  var shift = 0;
  var raw = 0;
  var at = offset;
  while (true) {
    if (at >= data.length || shift > 63) {
      throw const FormatException('a long that ends too soon');
    }
    final b = data[at++];
    raw |= (b & 0x7f) << shift;
    if (b & 0x80 == 0) break;
    shift += 7;
  }
  return ((raw >>> 1) ^ -(raw & 1), at);
}

/// A long in Avro's zig-zag encoding.
List<int> longBytes(int value) {
  var raw = (value << 1) ^ (value >> 63);
  final out = <int>[];
  while (raw & ~0x7f != 0) {
    out.add((raw & 0x7f) | 0x80);
    raw >>>= 7;
  }
  out.add(raw);
  return out;
}

/// The offset after one value of [schema] in [data] at [offset]. Throws
/// [FormatException] for bytes that end too soon.
int skipValue(Schema schema, Uint8List data, int offset) {
  int need(int at, int count) {
    if (count < 0 || at + count > data.length) {
      throw const FormatException('a value that ends too soon');
    }
    return at + count;
  }

  switch (schema) {
    case PrimitiveSchema(type: 'null'):
      return offset;
    case PrimitiveSchema(type: 'boolean'):
      return need(offset, 1);
    case PrimitiveSchema(type: 'int' || 'long') || EnumSchema():
      return readLong(data, offset).$2;
    case PrimitiveSchema(type: 'float'):
      return need(offset, 4);
    case PrimitiveSchema(type: 'double'):
      return need(offset, 8);
    case PrimitiveSchema():
      // bytes and string
      final (length, at) = readLong(data, offset);
      return need(at, length);
    case FixedSchema(:final json):
      return need(offset, (json! as Map<String, Object?>)['size']! as int);
    case RecordSchema(:final fields):
      var at = offset;
      for (final field in fields) {
        at = skipValue(field.schema, data, at);
      }
      return at;
    case UnionSchema(:final branches):
      final (index, at) = readLong(data, offset);
      if (index < 0 || index >= branches.length) {
        throw const FormatException('a union branch out of range');
      }
      return skipValue(branches[index], data, at);
    case ArraySchema(:final items):
      return _skipBlocks(data, offset, (at) => skipValue(items, data, at));
    case MapSchema(:final values):
      return _skipBlocks(data, offset, (at) {
        final (length, start) = readLong(data, at);
        return skipValue(values, data, need(start, length));
      });
  }
}

int _skipBlocks(Uint8List data, int offset, int Function(int at) item) {
  var at = offset;
  while (true) {
    final (count, next) = readLong(data, at);
    at = next;
    if (count == 0) return at;
    var n = count;
    if (n < 0) {
      n = -n;
      at = readLong(data, at).$2;
    }
    for (var i = 0; i < n; i++) {
      at = item(at);
    }
  }
}

/// The bytes of each top-level field of a record of [schema] whose encoding
/// is [payload], by field name, cut out of it; throws [FormatException] for
/// bytes that are no such record or leave bytes over.
Map<String, Uint8List> fieldBytes(RecordSchema schema, Uint8List payload) {
  final out = <String, Uint8List>{};
  var at = 0;
  for (final field in schema.fields) {
    final end = skipValue(field.schema, payload, at);
    out[field.name] = Uint8List.sublistView(payload, at, end);
    at = end;
  }
  if (at != payload.length) {
    throw const FormatException('bytes left over after the record');
  }
  return out;
}

/// The top-level field [name] of [schema], or null.
Field? fieldNamed(Schema schema, String name) {
  if (schema is! RecordSchema) return null;
  for (final field in schema.fields) {
    if (field.name == name) return field;
  }
  return null;
}

/// The full name of [schema], or null for a schema that is no record.
String? recordName(Schema schema) =>
    schema is RecordSchema ? schema.fullName : null;

/// The `axt.version` of a writer schema (types.md, section 3.2), or 0.
int axtVersionOf(Schema schema) => switch (schema.props['axt.version']) {
  final int v => v,
  _ => 0,
};

// --- lists merged per element (section 25) ----------------------------------

/// The member that keys the elements of a list merged per element, by the
/// full name of its item type (sync.md, section 25.1).
const Map<String, String> _elementKeys = {
  'axt.Relation': 'id',
  'axt.Extension': 'name',
};

final RegExp _keyTextId = RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
);
final RegExp _keyTextName = RegExp(
  r'^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$',
);
final RegExp _uuidish = RegExp(
  r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
);

/// The most elements a value of a list holds (fields.md, section 11.4).
final int maxElements = limit('fields.relations');

/// The member that keys the elements of the top-level field [name] of
/// [schema], for a list merged per element (sync.md, section 25.1), or null.
String? elementMember(Schema schema, String name) {
  final type = fieldNamed(schema, name)?.schema;
  if (type is! ArraySchema) return null;
  final items = type.items;
  return items is RecordSchema ? _elementKeys[items.fullName] : null;
}

/// The key of an element in a part name: a relation's id in lower case, an
/// extension's full name as it is (sync.md, section 25.1).
String elementKey(Object? value) {
  final text = '$value';
  return _uuidish.hasMatch(text) ? text.toLowerCase() : text;
}

/// The key of an element part or of a part within one, or null for a field
/// (sync.md, section 25.2).
String? keyOf(String name) {
  final parts = name.split('/');
  return parts.length > 1 ? parts[1] : null;
}

/// Whether [name] is that of an element part.
bool isElementPart(String name) => '/'.allMatches(name).length == 1;

/// Whether [name] is that of a part within an extension.
bool isWithinPart(String name) => '/'.allMatches(name).length == 2;

/// Whether [key] is a key text for the elements keyed by [member].
bool isKeyText(String member, String key) =>
    (member == 'id' ? _keyTextId : _keyTextName).hasMatch(key);

/// The value of an order part: the keys as an Avro array of strings.
Uint8List orderValue(List<String> order) {
  if (order.isEmpty) return Uint8List.fromList([0]);
  final out = <int>[...longBytes(order.length)];
  for (final key in order) {
    final bytes = utf8.encode(key);
    out
      ..addAll(longBytes(bytes.length))
      ..addAll(bytes);
  }
  out.add(0);
  return Uint8List.fromList(out);
}

/// The keys of an order part; throws [FormatException] for bytes that are
/// no array of strings.
List<String> orderOf(Uint8List value) {
  final out = <String>[];
  final end = _skipBlocks(value, 0, (at) {
    final (length, start) = readLong(value, at);
    if (length < 0 || start + length > value.length) {
      throw const FormatException('a key that ends too soon');
    }
    out.add(utf8.decode(Uint8List.sublistView(value, start, start + length)));
    return start + length;
  });
  if (end != value.length) {
    throw const FormatException('bytes left over after the order');
  }
  return out;
}

/// The value of an array with the items' bytes, in one block.
Uint8List listBytes(List<Uint8List> items) {
  if (items.isEmpty) return Uint8List.fromList([0]);
  return Uint8List.fromList([
    ...longBytes(items.length),
    for (final item in items) ...item,
    0,
  ]);
}

/// The parts of a value of the list merged per element [field] of [schema],
/// from the bytes of the value as a `DATA` carries it: the order part and one
/// element part for each element, `02` and the item's own bytes, cut out of
/// the value (sync.md, section 25.2).
Map<String, Uint8List> splitValue(Schema schema, String field, Uint8List data) {
  final member = elementMember(schema, field)!;
  final items = (fieldNamed(schema, field)!.schema as ArraySchema).items;
  final codec = AvroCodec(writer: items);
  final order = <String>[];
  final parts = <String, Uint8List>{};
  _skipBlocks(data, 0, (at) {
    final end = skipValue(items, data, at);
    final item = Uint8List.sublistView(data, at, end);
    final value = codec.decode(item)! as Map<String, Object?>;
    final key = elementKey(value[member]);
    order.add(key);
    parts['$field/$key'] = Uint8List.fromList([2, ...item]);
    return end;
  });
  return {field: orderValue(order), ...parts};
}

/// The parts that a change to the whole list [value] of [field] sets, where
/// the state holds [fields]: every part of the list, and the removal mark of
/// each element the state holds and the list lacks (sync.md, section 25.6).
Map<String, Uint8List> listChange(
  Schema schema,
  String field,
  Uint8List value,
  Map<String, FieldState> fields,
) {
  final parts = splitValue(schema, field, value);
  for (final entry in fields.entries) {
    final v = entry.value.value;
    if (fieldOf(entry.key) == field &&
        isElementPart(entry.key) &&
        !parts.containsKey(entry.key) &&
        v != null &&
        v.isNotEmpty &&
        v[0] == 2) {
      parts[entry.key] = Uint8List.fromList([0]);
    }
  }
  return parts;
}

/// The values of the field states of a record whose fields have [values],
/// as a `DATA` carries them: a list merged per element as its parts
/// (sync.md, section 25.6).
Map<String, Uint8List> recordParts(
  Schema schema,
  Map<String, Uint8List> values,
) => {
  for (final entry in values.entries)
    if (elementMember(schema, entry.key) == null)
      entry.key: entry.value
    else
      ...splitValue(schema, entry.key, entry.value),
};

/// The value of the record whose state is [state], read as [reader]: each
/// field from the field state of its name, decoded with the schema that the
/// field state names, which [writerOf] gives by its fingerprint, and
/// resolved to the field of [reader]; a list merged per element composed
/// from its parts (sync.md, sections 3.1 and 25.4). A field without a field
/// state, or whose value does not resolve, has the default of [reader].
Map<String, Object?> composeRecord(
  SyncState state,
  RecordSchema reader,
  Schema? Function(Uint8List fingerprint) writerOf,
) {
  final out = <String, Object?>{};
  for (final field in reader.fields) {
    final name = field.name;
    Object? value = field.defaultValue;
    try {
      if (elementMember(reader, name) == null) {
        final f = state.fields[name];
        final writer = f?.value == null ? null : writerOf(f!.schema);
        final from = writer == null ? null : fieldNamed(writer, name);
        if (from != null) {
          value = AvroCodec(
            writer: from.schema,
            reader: field.schema,
          ).decode(f!.value!);
        }
      } else {
        value = _composedList(state, reader, name, writerOf);
      }
    } on Object {
      value = field.defaultValue;
    }
    out[name] = value;
  }
  return out;
}

/// The value of the list merged per element [name] of [reader] in [state]
/// (sync.md, section 25.4).
List<Object?> _composedList(
  SyncState state,
  RecordSchema reader,
  String name,
  Schema? Function(Uint8List fingerprint) writerOf,
) {
  final items = (fieldNamed(reader, name)!.schema as ArraySchema).items;
  final elements = <String, FieldState>{};
  for (final MapEntry(:key, :value) in state.fields.entries) {
    final v = value.value;
    if (fieldOf(key) == name &&
        isElementPart(key) &&
        v != null &&
        v.isNotEmpty &&
        v[0] == 2) {
      elements[keyOf(key)!] = value;
    }
  }
  final order = state.fields[name]?.value;
  final keys = <String>[
    for (final key in order == null ? const <String>[] : orderOf(order))
      if (elements.containsKey(key)) key,
  ];
  final placed = <String>{};
  final ordered = [
    for (final key in keys)
      if (placed.add(key)) key,
    ...(elements.keys.where((k) => !placed.contains(k)).toList()
      ..sort(_byCodePoints)),
  ];
  return [
    for (final key in ordered.take(maxElements))
      for (final f in [elements[key]!])
        AvroCodec(
          writer: (fieldNamed(writerOf(f.schema)!, name)!.schema as ArraySchema)
              .items,
          reader: items,
        ).decode(Uint8List.sublistView(f.value!, 1)),
  ];
}

int _byCodePoints(String a, String b) {
  final x = a.runes.toList();
  final y = b.runes.toList();
  for (var i = 0; i < x.length && i < y.length; i++) {
    if (x[i] != y[i]) return x[i] - y[i];
  }
  return x.length - y.length;
}

/// Whether the owner's element part of [key] in [field] is a copy: the
/// extension as the record showed it, stamped by the owner's change within
/// it, which a part within it has the stamp and the device of (sync.md,
/// section 25.7).
bool isCopy(Map<String, FieldState> fields, String field, String key) {
  final element = fields['$field/$key'];
  if (element == null) return false;
  final prefix = '$field/$key/';
  return fields.entries.any(
    (e) =>
        e.key.startsWith(prefix) &&
        isWithinPart(e.key) &&
        e.value.stamp == element.stamp &&
        sameBytes(e.value.device, element.device),
  );
}

/// The schemas a device holds, by the hexadecimal text of their
/// fingerprints.
typedef Schemas = Map<String, Schema>;

String _hex(List<int> bytes) =>
    [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')].join();

/// The writer schema of an extension [name] whose data is [data], among
/// [schemas]: the one its single-object header names, if its full name is
/// the extension's (fields.md, section 12.2); null otherwise.
Schema? _extensionWriter(String name, Uint8List data, Schemas schemas) {
  if (data.length < 10 || data[0] != 0xc3 || data[1] != 0x01) return null;
  final schema = schemas[_hex(Uint8List.sublistView(data, 2, 10))];
  return schema != null && recordName(schema) == name ? schema : null;
}

/// The holder's own writer schema of the extension type [name], with its
/// fingerprint: of the schemas with the full name, the one of the highest
/// `axt.version`, then of the highest fingerprint.
(Schema, String)? ownExtension(String name, Schemas schemas) {
  (Schema, String)? best;
  for (final entry in schemas.entries) {
    if (recordName(entry.value) != name) continue;
    final b = best;
    if (b == null ||
        axtVersionOf(entry.value) > axtVersionOf(b.$1) ||
        (axtVersionOf(entry.value) == axtVersionOf(b.$1) &&
            entry.key.compareTo(b.$2) > 0)) {
      best = (entry.value, entry.key);
    }
  }
  return best;
}

Uint8List _hexBytes(String hex) => Uint8List.fromList([
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);

/// The Avro encoding of an `axt.Extension` with [name] and [data].
Uint8List extensionItem(String name, Uint8List data) {
  final encoded = utf8.encode(name);
  return Uint8List.fromList([
    ...longBytes(encoded.length),
    ...encoded,
    ...longBytes(data.length),
    ...data,
  ]);
}

/// The name and the data of an `axt.Extension` item.
(String, Uint8List) _extensionOf(Uint8List item) {
  final (length, at) = readLong(item, 0);
  final name = utf8.decode(Uint8List.sublistView(item, at, at + length));
  final (size, start) = readLong(item, at + length);
  return (name, Uint8List.sublistView(item, start, start + size));
}

/// The value of an extension composed from the element [item] and the
/// [parts] within it (sync.md, section 25.9): the parts that hold a value
/// and are later than the element part [element], or all of them where the
/// element is the sender's (null), each in the place of its field, resolved
/// against the holder's own writer schema of the extension's type. Without
/// such a part, or for an extension of a type the holder does not know, the
/// element as it is.
Uint8List withinExtension(
  Uint8List item,
  FieldState? element,
  Map<String, FieldState> parts,
  Schemas schemas,
) {
  final names = parts.keys.toList()..sort();
  final onTop = <String, FieldState>{
    for (final name in names)
      if (parts[name]!.value != null &&
          (element == null ||
              laterByStamp(
                parts[name]!.stamp,
                parts[name]!.device,
                element.stamp,
                element.device,
              )))
        name.substring(name.lastIndexOf('/') + 1): parts[name]!,
  };
  if (onTop.isEmpty) return item;
  final (name, data) = _extensionOf(item);
  final writer = _extensionWriter(name, data, schemas);
  final own = ownExtension(name, schemas);
  if (writer == null || own == null) return item;
  final record = {
    ...AvroCodec(
          writer: writer,
          reader: own.$1,
        ).decode(Uint8List.sublistView(data, 10))!
        as Map<String, Object?>,
  };
  for (final entry in onTop.entries) {
    final written = schemas[_hex(entry.value.schema)];
    final one = written == null || recordName(written) != name
        ? null
        : fieldNamed(written, entry.key);
    final mine = fieldNamed(own.$1, entry.key);
    if (one == null || mine == null) continue;
    record[entry.key] = AvroCodec(
      writer: one.schema,
      reader: mine.schema,
    ).decode(entry.value.value!);
  }
  final encoded = AvroCodec(writer: own.$1).encode(record);
  return extensionItem(
    name,
    Uint8List.fromList([0xc3, 0x01, ..._hexBytes(own.$2), ...encoded]),
  );
}

/// [withinExtension] for the element of [key] in the list [field], with the
/// element part and the parts within it that [fields] holds; the element as
/// it is without parts within it. In an owner's layer an element part that
/// is a copy is no element part of the owner's (sync.md, section 25.7).
Uint8List elementWithin(
  String field,
  String key,
  Uint8List item,
  Map<String, FieldState> fields,
  Schemas schemas,
) {
  final prefix = '$field/$key/';
  final parts = {
    for (final e in fields.entries)
      if (e.key.startsWith(prefix) && isWithinPart(e.key)) e.key: e.value,
  };
  if (parts.isEmpty) return item;
  final element = isCopy(fields, field, key) ? null : fields['$field/$key'];
  return withinExtension(item, element, parts, schemas);
}

/// The elements of a list merged per element of a received record, as the
/// items' bytes: the sender's, from its value, and those the device shows
/// with the owner's parts [over] them (sync.md, section 25.7): the sender's
/// elements in the sender's order, each as the owner's part has it and left
/// out for a removal mark, then the elements only the owner's layer holds,
/// in the order of the owner's order part and then by their keys; at most
/// [maxElements]. Each extension shown has the owner's parts within it, of
/// the field states [own] of the owner's layer, on top (section 25.9).
(List<Uint8List>, List<Uint8List>) ownerElements(
  Schema schema,
  String field,
  Uint8List value,
  Map<String, Uint8List> over,
  Map<String, FieldState> own,
  Schemas schemas,
) {
  final theirs = splitValue(schema, field, value);
  final order = orderOf(theirs[field]!);
  final sender = [
    for (final k in order) Uint8List.sublistView(theirs['$field/$k']!, 1),
  ];
  final shownParts = <(String, Uint8List)>[
    for (final k in order)
      (
        k,
        isCopy(own, field, k)
            ? theirs['$field/$k']!
            : over['$field/$k'] ?? theirs['$field/$k']!,
      ),
  ];
  final mine = over.containsKey(field) ? orderOf(over[field]!) : <String>[];
  final added = [
    for (final n in over.keys)
      if (fieldOf(n) == field && isElementPart(n) && !order.contains(keyOf(n)))
        keyOf(n)!,
  ]..sort();
  for (final k in {
    ...[
      for (final k in mine)
        if (!order.contains(k)) k,
    ],
    ...added,
  }) {
    final part = over['$field/$k'];
    if (part != null) shownParts.add((k, part));
  }
  final out = [
    for (final (k, part) in shownParts)
      if (part.isNotEmpty && part[0] == 2)
        elementWithin(field, k, Uint8List.sublistView(part, 1), own, schemas),
  ].take(maxElements).toList();
  return (sender, out);
}

bool _sameItems(List<Uint8List> a, List<Uint8List> b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (!sameBytes(a[i], b[i])) return false;
  }
  return true;
}

// --- what a device shows of a received record (section 22.1) ----------------

/// What a device shows of a received record (sync.md, section 22.1).
enum Shown {
  none('none'),
  there('there'),
  deletedByOwner('deleted_by_owner'),
  deletedBySender('deleted_by_sender'),
  kept('kept');

  const Shown(this.code);

  /// The name of the conformance vectors.
  final String code;
}

/// The values of a `DATA` of the sender's layer: the bytes of each top-level
/// field and the fingerprint of their writer schema.
typedef DataValues = ({Map<String, Uint8List> values, Uint8List schema});

/// A shown value: its bytes, the fingerprint of their schema, and whether it
/// comes from the owner's layer.
typedef ShownValue = ({Uint8List value, Uint8List schema, bool fromOwner});

/// The field states of an owner's layer that hold an owner's value (sync.md,
/// section 17.1).
Map<String, FieldState> ownerValues(SyncState? layer) => {
  if (layer != null)
    for (final e in layer.fields.entries)
      if (e.value.value != null) e.key: e.value,
};

/// What a device shows of a received record, from its two layers alone, by
/// the rules 0 to 3b of sync.md, section 22.1: [data] is the `DATA` the
/// sender's layer ends in, or [tombstone] the version of the `DELETE` it
/// ends in, with [beside], the `DATA` beside the tombstone if the device
/// holds one; with neither, the device holds no record message. [layer] is
/// the owner's layer, [schemas] the schemas the device holds.
({Shown record, Map<String, ShownValue> fields}) shown({
  DataValues? data,
  int? tombstone,
  DataValues? beside,
  SyncState? layer,
  required Schemas schemas,
}) {
  if (data == null && tombstone == null) {
    return (record: Shown.none, fields: {});
  }
  if (layer?.removal?.stands ?? false) {
    return (record: Shown.deletedByOwner, fields: {});
  }
  final own = ownerValues(layer);
  var values = data;
  if (values == null) {
    final keep = layer?.keep;
    final kept = keep != null && !keep.givenUp && keep.version >= tombstone!;
    if (!kept || beside == null || own.isEmpty) {
      return (record: Shown.deletedBySender, fields: {});
    }
    values = beside;
  }
  final writer = schemas[_hex(values.schema)];
  final out = <String, ShownValue>{};
  for (final MapEntry(key: name, value: value) in values.values.entries) {
    if (writer != null && elementMember(writer, name) != null) {
      final over = {
        for (final e in own.entries)
          if (fieldOf(e.key) == name) e.key: e.value.value!,
      };
      final (sender, items) = ownerElements(
        writer,
        name,
        value,
        over,
        own,
        schemas,
      );
      out[name] = _sameItems(items, sender)
          ? (value: value, schema: values.schema, fromOwner: false)
          : (value: listBytes(items), schema: values.schema, fromOwner: true);
      continue;
    }
    final mine = own[name];
    out[name] = mine == null
        ? (value: value, schema: values.schema, fromOwner: false)
        : (value: mine.value!, schema: mine.schema, fromOwner: true);
  }
  return (record: data != null ? Shown.there : Shown.kept, fields: out);
}
