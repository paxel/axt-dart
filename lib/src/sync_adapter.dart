/// The answers of the conformance adapter for the category `sync` (AXT
/// `spec/conformance.md`, section 5.14): JSON in, calls of the library, JSON
/// out. Not exported: only `conformance_adapter.dart` uses it.
library;

import 'dart:convert';
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:avro/avro.dart';

import '../examples.dart' show Appointment;
import 'bricks.dart' show descriptionFromJson;
import 'envelope.dart' show Kind, decodeBody, decodeMessage;
import 'record_decoder.dart' show parseTypeSchema;
import 'siblings.dart';
import 'sync.dart';

/// Reads the Bytes of the vectors: hexadecimal text or a deflated object.
typedef BytesOf = Uint8List Function(Object? value);

String hexOf(List<int> bytes) =>
    [for (final b in bytes) b.toRadixString(16).padLeft(2, '0')].join();

Uint8List unhex(String text) => Uint8List.fromList([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

int stampOf(Object? text) => int.parse(text! as String);

int? stampOrNull(Object? text) => text == null ? null : stampOf(text);

String? stampText(int? stamp) => stamp?.toString();

/// A State of section 5.14.
SyncState? stateOf(Object? json) {
  if (json == null) return null;
  final v = json as Map<String, Object?>;
  final removal = v['removal'] as Map<String, Object?>?;
  final keep = v['keep'] as Map<String, Object?>?;
  return SyncState(
    {
      for (final MapEntry(:key, :value)
          in (v['fields']! as Map<String, Object?>).entries)
        key: fieldStateOf(value! as Map<String, Object?>),
    },
    removal: removal == null
        ? null
        : Removal(
            stampOf(removal['stamp']),
            unhex(removal['device']! as String),
            stands: removal['stands']! as bool,
          ),
    stateStamp: stampOrNull(v['state_stamp']),
    keep: keep == null
        ? null
        : Keep(
            stampOf(keep['stamp']),
            unhex(keep['device']! as String),
            stampOf(keep['version']),
            givenUp: keep['given_up']! as bool,
          ),
  );
}

FieldState fieldStateOf(Map<String, Object?> f) => FieldState(
  switch (f['value']) {
    final String v => unhex(v),
    _ => null,
  },
  unhex(f['schema']! as String),
  stampOf(f['stamp']),
  unhex(f['device']! as String),
);

Map<String, Object?> fieldStateJson(FieldState f) => {
  'value': f.value == null ? null : hexOf(f.value!),
  'schema': hexOf(f.schema),
  'stamp': '${f.stamp}',
  'device': hexOf(f.device),
};

Map<String, Object?>? removalJson(Removal? r) => r == null
    ? null
    : {'stamp': '${r.stamp}', 'device': hexOf(r.device), 'stands': r.stands};

Map<String, Object?>? keepJson(Keep? k) => k == null
    ? null
    : {
        'stamp': '${k.stamp}',
        'device': hexOf(k.device),
        'version': '${k.version}',
        'given_up': k.givenUp,
      };

/// A State as JSON; that of an owner's layer, with [layer], has `keep`.
Map<String, Object?>? stateJson(SyncState? state, {bool layer = false}) =>
    state == null
    ? null
    : {
        'fields': {
          for (final e in state.fields.entries) e.key: fieldStateJson(e.value),
        },
        'removal': removalJson(state.removal),
        if (layer) 'keep': keepJson(state.keep),
        'state_stamp': stampText(state.stateStamp),
      };

Map<String, Object?> _accept(Object? value) => {'accept': value};

Map<String, Object?> nextStampOp(Map<String, Object?> input) => _accept({
  'stamp': stampText(
    nextStamp(
      stampOf(input['now_ms']),
      stampOf(input['highest']),
      input['r']! as int,
    ),
  ),
});

ChangeAction actionOf(Object? text) => switch (text) {
  'create' => ChangeAction.create,
  'set' => ChangeAction.set,
  'delete' => ChangeAction.delete,
  _ => ChangeAction.takeBack,
};

Map<String, Uint8List> valuesOf(Object? json, BytesOf bytes) => {
  for (final e in (json! as Map<String, Object?>).entries)
    e.key: bytes(e.value),
};

Map<String, Object?> changeOp(Map<String, Object?> input, BytesOf bytes) {
  final r = input['r']! as List<Object?>;
  final state = stateOf(input['state']);
  final done = change(
    state,
    device: unhex(input['device']! as String),
    action: actionOf(input['action']),
    values: valuesOf(input['values'], bytes),
    schema: unhex(input['schema']! as String),
    nowMs: stampOf(input['now_ms']),
    nowMsState: stampOf(input['now_ms_state']),
    highest: stampOf(input['highest']),
    r: (r[0]! as int, r[1]! as int),
    toPass: stampOrNull(input['to_pass']),
  );
  return _accept({
    'made': done.made,
    'state': stateJson(done.state),
    'highest': '${done.highest}',
    'to_pass': stampText(done.toPass),
  });
}

Map<String, Object?> mergeOp(Map<String, Object?> input) {
  final own = input['own'] as Map<String, Object?>?;
  final other = input['other']! as Map<String, Object?>;
  final layer =
      (own?.containsKey('keep') ?? false) || other.containsKey('keep');
  final done = deviceMerge(
    stateOf(own),
    stateOf(other)!,
    nowMs: stampOf(input['now_ms']),
    highest: stampOf(input['highest']),
    r: input['r']! as int,
    siblingStamp: stampOrNull(input['sibling_stamp']),
    toPass: stampOrNull(input['to_pass']),
  );
  return _accept({
    'state': stateJson(done.state, layer: layer),
    'stands': {
      for (final e in done.merged.otherStands.entries)
        e.key: e.value ? 'other' : 'own',
    },
    'removal_taken': done.merged.removalTaken,
    'deleted': done.state.deleted,
    'highest': '${done.highest}',
    'sibling_stamp': stampText(done.siblingStamp),
    'to_pass': stampText(done.toPass),
  });
}

Map<String, Object?> deletedOp(Map<String, Object?> input) {
  final state = stateOf(input['state'])!;
  final versions = input['versions']! as Map<String, Object?>;
  final message = recordMessage(
    state,
    writerFields: {
      ...(input['writer_fields']! as List<Object?>).cast<String>(),
    },
    writerVersion: input['writer_version']! as int,
    versionOf: (fp) => (versions[hexOf(fp)] as int?) ?? 0,
  );
  return _accept({
    'deleted': state.deleted,
    'message': message == null
        ? null
        : {
            'kind': message.kind == MessageKind.data ? 'DATA' : 'DELETE',
            'version': '${message.version}',
          },
  });
}

Map<String, Object?> beginStampingOp(Map<String, Object?> input) {
  final done = beginStamping(
    unhex(input['device']! as String),
    [for (final s in input['states']! as List<Object?>) stateOf(s)!],
    nowMs: stampOf(input['now_ms']),
    highest: stampOf(input['highest']),
    r: (input['r']! as List<Object?>).cast<int>(),
  );
  return _accept({
    'begun': done.begun,
    'states': [for (final s in done.states) stateJson(s)],
    'highest': '${done.highest}',
  });
}

Map<String, Object?> staleOp(Map<String, Object?> input) {
  final done = stale(
    receiverVersion: stampOf(input['receiver_version']),
    stateStamp: stampOrNull(input['state_stamp']),
    siblingStamp: stampOrNull(input['sibling_stamp']),
    toPass: stampOrNull(input['to_pass']),
    counted: input['counted']! as bool,
    sibling: input['sibling']! as bool,
    maySend: input['may_send']! as bool,
    nowMs: stampOf(input['now_ms']),
    highest: stampOf(input['highest']),
    r: input['r']! as int,
  );
  return _accept({
    'highest': '${done.highest}',
    'stamps': done.stamps,
    'to_pass': stampText(done.toPass),
    'resend': stampText(done.resend),
  });
}

Map<String, Object?> passVersionOp(Map<String, Object?> input) {
  final done = passVersion(
    stateStamp: stampOf(input['state_stamp']),
    toPass: stampOf(input['to_pass']),
    maySend: input['may_send']! as bool,
    nowMs: stampOf(input['now_ms']),
    highest: stampOf(input['highest']),
    r: input['r']! as int,
  );
  return _accept({
    'resend': stampText(done.resend),
    'to_pass': stampText(done.toPass),
    'highest': '${done.highest}',
  });
}

Map<String, Object?> withdrawalStampOp(Map<String, Object?> input) {
  final done = withdrawalStamp(
    shareAgain: input['occasion'] == 'share_again',
    stateStamp: stampOrNull(input['state_stamp']),
    withdrawals: [
      for (final w in input['withdrawals']! as List<Object?>) stampOf(w),
    ],
    nowMs: stampOf(input['now_ms']),
    highest: stampOf(input['highest']),
    r: input['r']! as int,
  );
  return _accept({
    'version': stampText(done.version),
    'state_stamp': stampText(done.stateStamp),
    'highest': '${done.highest}',
  });
}

/// The text of cat-a-log's extension of types.md, section 9, the schema
/// derived from its description, which the device of `shown` holds.
const String catExtensionSchema =
    '{"axt.version":1,"doc":"What cat-a-log adds to a pet that is a cat.",'
    '"fields":[{"default":"","doc":"The TASSO registration; empty if none.",'
    '"name":"tasso_id","type":"string"},{"default":"","doc":"The colour of '
    'the fur; empty if not known.","name":"fur","type":"string"}],'
    '"name":"CatExtension","namespace":"org.example.catalog","type":"record"}';

/// The schemas a set of texts gives, by their fingerprints.
Schemas schemasOf(Iterable<String> texts) => {
  for (final text in texts)
    for (final schema in [parseTypeSchema(text)])
      hexOf(crc64ToBytes(schema.crc64)): schema,
};

final Schemas _shownSchemas = schemasOf([
  Appointment.avroType.schemaJson,
  catExtensionSchema,
]);

DataValues? dataValuesOf(Object? json, BytesOf bytes) {
  if (json == null) return null;
  final v = json as Map<String, Object?>;
  return (
    values: valuesOf(v['values'], bytes),
    schema: unhex(v['schema']! as String),
  );
}

Map<String, Object?> shownJson(
  ({Shown record, Map<String, ShownValue> fields}) s,
) => {
  'record': s.record.code,
  'fields': {
    for (final e in s.fields.entries)
      e.key: {
        'value': hexOf(e.value.value),
        'schema': hexOf(e.value.schema),
        'from': e.value.fromOwner ? 'owner' : 'sender',
      },
  },
};

Map<String, Object?> shownOp(Map<String, Object?> input, BytesOf bytes) {
  final sender = input['sender'] as Map<String, Object?>?;
  final layer = stateOf(input['layer']);
  final there = sender?['state'] == 'there';
  return _accept(
    shownJson(
      shown(
        data: there ? dataValuesOf(sender, bytes) : null,
        tombstone: sender == null || there ? null : stampOf(sender['version']),
        beside: there ? null : dataValuesOf(sender?['beside'], bytes),
        layer: layer,
        schemas: _shownSchemas,
      ),
    ),
  );
}

/// Version 2 of the appointment, with a room, and version 3, whose title is
/// a number, as the sessions of section 5.14 know them.
final List<String> _laterAppointments = () {
  Map<String, Object?> v1() =>
      jsonDecode(Appointment.avroType.schemaJson) as Map<String, Object?>;
  final two = v1()..['axt.version'] = 2;
  (two['fields']! as List<Object?>).add({
    'name': 'room',
    'type': 'string',
    'default': '',
    'doc': 'The room.',
  });
  final three = v1()..['axt.version'] = 3;
  ((three['fields']! as List<Object?>).first! as Map<String, Object?>)
    ..['type'] = 'long'
    ..['default'] = 0;
  return [jsonEncode(two), jsonEncode(three)];
}();

/// The schema texts a device of a session shows records with, by
/// fingerprint, besides those it holds.
final Map<String, String> _knownSchemas = {
  for (final text in [Appointment.avroType.schemaJson, ..._laterAppointments])
    fingerprintOf(text): text,
};

OnDelete? _onDelete(Object? text) => switch (text) {
  null => null,
  'keep' => OnDelete.keep,
  'ask' => OnDelete.ask,
  _ => OnDelete.delete,
};

List<String> _strings(Object? json) => [
  ...((json ?? const <Object?>[]) as List<Object?>).cast<String>(),
];

/// A held record of section 5.14: its id, the record and what the device
/// keeps for each sibling.
(
  String,
  SetRecord,
  Map<String, ({bool known, List<String> delivered, bool removal})>,
)
_heldOf(Object? json) {
  final v = json! as Map<String, Object?>;
  return (
    v['id']! as String,
    SetRecord(
      v['type']! as String,
      stateOf(v['state'])!,
      siblingStamp: stampOrNull(v['sibling_stamp']),
      toPass: stampOrNull(v['to_pass']),
      incomplete: v['incomplete']! as bool,
    ),
    {
      for (final MapEntry(:key, :value)
          in ((v['siblings'] ?? const <String, Object?>{})
                  as Map<String, Object?>)
              .entries)
        key: _keptOf(value! as Map<String, Object?>),
    },
  );
}

({bool known, List<String> delivered, bool removal}) _keptOf(
  Map<String, Object?> v,
) => (
  known: v['known']! as bool,
  delivered: _strings(v['delivered']),
  removal: v['removal']! as bool,
);

/// A known sender of section 5.14, with the states of its layers read.
Map<String, Object?> _senderOf(Object? json) {
  final v = {...json! as Map<String, Object?>};
  v['layers'] = [
    for (final layer in v['layers']! as List<Object?>)
      {
        ...layer! as Map<String, Object?>,
        'state': stateOf((layer as Map<String, Object?>)['state']),
      },
  ];
  return v;
}

Future<SetDevice> _deviceOf(Map<String, Object?> v, BytesOf bytes) async {
  final device = await SetDevice.create(
    unhex(v['seed']! as String),
    _strings(v['siblings']),
    highest: stampOf(v['highest']),
    removed: _strings(v['removed']),
    others: _strings(v['others']),
    gone: _strings(v['gone']),
    refused: _strings(v['refused']),
    relay: _strings(v['relay']),
    offerIds: _strings(v['offer_ids']),
    requestIds: _strings(v['request_ids']),
    forwardIds: _strings(v['forward_ids']),
    descriptions: [
      for (final d in v['descriptions']! as List<Object?>)
        descriptionFromJson(d),
    ],
    onDelete: _onDelete(v['on_delete']) ?? OnDelete.delete,
    onWithdraw: _onDelete(v['on_withdraw']),
    knownSchemas: _knownSchemas,
  );
  for (final sender in (v['senders'] ?? const <Object?>[]) as List<Object?>) {
    device.know(_senderOf(sender), bytes);
  }
  for (final f in (v['forgotten'] ?? const <Object?>[]) as List<Object?>) {
    final m = f! as Map<String, Object?>;
    device.holdForgotten(
      m['origin']! as String,
      _strings(m['current']),
      _strings(m['removed']),
    );
  }
  for (final MapEntry(:key, :value)
      in (v['accepted']! as Map<String, Object?>).entries) {
    device.holdAccepted(key, _strings(value));
  }
  for (final MapEntry(:key, :value)
      in (v['manifests']! as Map<String, Object?>).entries) {
    final raw = bytes(value);
    final body =
        decodeBody(Kind.manifest, decodeMessage(raw).body)!
            as Map<String, Object?>;
    device.manifests[key] = (body['revision']! as int, raw);
  }
  for (final MapEntry(:key, :value)
      in (v['passed']! as Map<String, Object?>).entries) {
    device.passed[key] = {
      for (final e in (value! as Map<String, Object?>).entries)
        e.key: e.value! as int,
    };
  }
  for (final record in v['records']! as List<Object?>) {
    final (id, held, siblings) = _heldOf(record);
    device.hold(id, held, siblings);
  }
  for (final MapEntry(:key, :value)
      in ((v['shares'] ?? const <String, Object?>{}) as Map<String, Object?>)
          .entries) {
    for (final sender in _strings(value)) {
      device.holdShare(key, sender);
    }
  }
  for (final s in (v['stopped'] ?? const <Object?>[]) as List<Object?>) {
    final m = s! as Map<String, Object?>;
    device.holdStop(m['sender']! as String, m['id'] as String?);
  }
  for (final a in (v['answers'] ?? const <Object?>[]) as List<Object?>) {
    final m = a! as Map<String, Object?>;
    device.holdAnswer(
      m['sender']! as String,
      m['proposal_id']! as String,
      m['answer']! as String,
    );
  }
  device.showProposals();
  return device;
}

Map<String, Object?> _siblingsJson(
  SetDevice device,
  Ref ref,
  SyncState state, {
  bool layer = false,
}) {
  final parts = partsOf(state);
  return {
    for (final sibling in [...device.siblings]..sort())
      sibling: () {
        final kept = device.siblingRecord(sibling, ref);
        final delivered = kept.delivered.intersection(parts);
        return {
          'known': kept.known,
          'delivered': [
            for (final p in delivered)
              if (p is NamedField) p.$1,
          ]..sort(),
          'removal': delivered.any((p) => p is Removal),
          if (layer) 'keep': delivered.any((p) => p is Keep),
        };
      }(),
  };
}

Map<String, Object?> _query(SetDevice device, Object? rid) {
  final key = uuidKey(rid! as String);
  final held = key == null ? null : device.records[key];
  final requests = device.openRequests;
  if (held == null) {
    return {
      'record': null,
      'highest': '${device.highest}',
      'requests': requests,
    };
  }
  return {
    'record': {
      'type': held.type,
      'state': stateJson(held.state),
      'sibling_stamp': stampText(held.siblingStamp),
      'to_pass': stampText(held.toPass),
      'incomplete': held.incomplete,
      'held_back': device.heldBack(held),
      'siblings': _siblingsJson(device, (serial: 0, key: key!), held.state),
    },
    'highest': '${device.highest}',
    'requests': requests,
  };
}

Map<String, Object?> _queryReceived(
  SetDevice device,
  String signer,
  Object? rid,
) {
  final out = <String, Object?>{
    'sender': null,
    'refused': device.refusedKeys,
    'forgotten': [
      for (final f in device.forgotten)
        {'origin': f.origin, 'current': f.current, 'removed': f.removed},
    ],
    'highest': '${device.highest}',
    'requests': device.openRequests,
  };
  final info = device.senderInfo(signer);
  if (info == null) return out;
  final sender = info.sender;
  out['sender'] = {
    'origin': sender.first,
    'known_by': sender.knownBy == null
        ? 'user'
        : ([...sender.knownBy!]..sort()),
    'current': info.current,
    'removed': info.removed,
    'kept': [
      for (final k in info.kept)
        {'message_hash': k.hash, 'delivered': k.delivered},
    ],
  };
  final key = rid == null ? null : uuidKey(rid as String);
  if (key == null) return out;
  final rec = sender.records[key];
  final layer = device.layerOf(sender, rid! as String);
  out['received'] = rec == null
      ? null
      : {
          'type': rec.type,
          'version': '${rec.version}',
          'state': rec.there
              ? 'there'
              : (rec.kind == Kind.withdraw ? 'withdrawn' : 'tombstone'),
          'message_hash': shaOf(rec.message),
          'beside': rec.beside == null
              ? null
              : {
                  'version': '${rec.beside!.version}',
                  'message_hash': shaOf(rec.beside!.message),
                },
        };
  out['layer'] = layer == null
      ? null
      : {
          'type': layer.type,
          'state': stateJson(layer.state, layer: true),
          'siblings': _siblingsJson(
            device,
            (serial: sender.serial, key: key),
            layer.state,
            layer: true,
          ),
        };
  out['shown'] = shownJson(device.shownOf(sender, rid as String));
  return out;
}

Map<String, Object?> _proposals(SetDevice device, String signer) {
  final p = device.proposalsOf(signer);
  return {
    'proposals': [
      for (final k in p.proposals)
        {
          'proposal_id': k.proposalId,
          'id': k.id,
          'message_hash': k.hash,
          'shown': k.shown,
        },
    ],
    'answers': [
      for (final (pid, answer) in p.answers)
        {'proposal_id': _uuidText(pid), 'answer': answer},
    ],
  };
}

/// A proposal id as the key gives it: one that is no UUID counts as the nil
/// UUID.
String _uuidText(String key) =>
    key.isEmpty ? '00000000-0000-0000-0000-000000000000' : key;

/// One step of a session of section 5.14 on the device: its answer.
Future<Map<String, Object?>> _play(
  SetDevice device,
  Map<String, Object?> step,
  BytesOf bytes,
) async {
  device.at(
    stampOf(step['now_ms'] ?? '0'),
    ((step['r'] ?? const <Object?>[]) as List<Object?>).cast<int>(),
  );
  final Map<String, Object?> answer;
  List<String> hexes(List<Uint8List> sent) => [for (final m in sent) hexOf(m)];
  if (step.containsKey('receive')) {
    final (outcome, sent) = await device.receive(
      bytes(step['receive']),
      step['from'] as String?,
    );
    answer = {'outcome': outcome, 'sent': hexes(sent)};
  } else if (step.containsKey('change')) {
    final c = step['change']! as Map<String, Object?>;
    final values = c['values']! as Map<String, Object?>;
    final (made, sent) = c.containsKey('sender')
        ? await device.layerChange(
            c['sender']! as String,
            c['id']! as String,
            c['action']! as String,
            {
              for (final e in values.entries)
                e.key: e.value == null ? Uint8List(0) : bytes(e.value),
            },
          )
        : await device.userChange(
            c['id']! as String,
            c['type']! as String,
            actionOf(c['action']),
            valuesOf(values, bytes),
            unhex(c['schema']! as String),
          );
    answer = {'made': made, 'sent': hexes(sent)};
  } else if (step.containsKey('take')) {
    final did = await device.take(
      bytes(step['take']),
      step['schema'] as String?,
      file: (step['file'] ?? false) as bool,
    );
    answer = {
      if (did.taken != null)
        'taken': did.taken
      else ...{
        'outcome': did.outcome,
        'kept_fields': did.keptFields,
      },
      'sent': hexes(did.sent),
    };
  } else if (step.containsKey('forget')) {
    device.forget(step['forget']! as String);
    answer = {'sent': <String>[]};
  } else if (step.containsKey('answer')) {
    final a = step['answer']! as Map<String, Object?>;
    final (made, sent) = await device.answerProposal(
      a['sender']! as String,
      a['proposal_id']! as String,
      a['answer']! as String,
    );
    answer = {'made': made, 'sent': hexes(sent)};
  } else if (step.containsKey('answered')) {
    final a = step['answered']! as Map<String, Object?>;
    answer = {
      'sent': hexes(
        await device.answeredProposal(
          a['sender']! as String,
          a['proposal_id']! as String,
          a['answer']! as String,
        ),
      ),
    };
  } else if (step.containsKey('stop')) {
    final a = step['stop']! as Map<String, Object?>;
    answer = {
      'sent': hexes(
        await device.stop(a['sender']! as String, a['id'] as String?),
      ),
    };
  } else if (step.containsKey('share')) {
    final a = step['share']! as Map<String, Object?>;
    answer = {
      'sent': hexes(
        await device.share(
          a['id']! as String,
          a['sender']! as String,
          a['shared']! as bool,
        ),
      ),
    };
  } else if (step.containsKey('proposals')) {
    return _proposals(device, step['proposals']! as String);
  } else if (step.containsKey('file_record')) {
    final (taken, sent) = await device.fileRecord(
      bytes(step['file_record']),
      step['schema']! as String,
    );
    answer = {'taken': taken, 'sent': hexes(sent)};
  } else if (step.containsKey('flush_acks')) {
    answer = {'sent': hexes(await device.flushAcks())};
  } else if (step.containsKey('add')) {
    answer = {'sent': hexes(await device.add(step['add']! as String))};
  } else if (step.containsKey('remove')) {
    final now = device.remove(
      step['remove']! as String,
      move: (step['move'] ?? false) as bool,
    );
    answer = {'sent': <String>[], 'introduced': now};
  } else if (step.containsKey('senders_kept')) {
    answer = {'sent': <String>[], 'introduced': device.sendersKept()};
  } else if (step.containsKey('reconnect')) {
    answer = {
      'sent': hexes(await device.reconnect(step['reconnect']! as String)),
    };
  } else if (step.containsKey('days')) {
    answer = {'sent': hexes(await device.days(step['days']! as int))};
  } else if (step.containsKey('restore')) {
    final backup = step['restore']! as Map<String, Object?>;
    final sent = await device.restore(
      stampOf(backup['highest']),
      [
        for (final r in backup['records']! as List<Object?>)
          for (final (id, held, _) in [_heldOf(r)]) (id, held),
      ],
      acted: {
        for (final e in (backup['acted']! as Map<String, Object?>).entries)
          e.key: _strings(e.value),
      },
      senders: [
        for (final s
            in (backup['senders'] ?? const <Object?>[]) as List<Object?>)
          _senderOf(s),
      ],
      refused: _strings(backup['refused']),
      bytesOf: bytes,
    );
    answer = {'sent': hexes(sent)};
  } else if (step.containsKey('sender')) {
    return _queryReceived(device, step['sender']! as String, step['query']);
  } else {
    return _query(device, step['query']);
  }
  if (device.partsLeft) {
    throw StateError('the step gives a random part the device does not draw');
  }
  device.tidyProposals();
  answer['passed'] = [
    for (final (to, m) in device.takePassed()) {'to': to, 'manifest': hexOf(m)},
  ];
  return answer;
}

/// Whether a session rebuilds the device from its snapshot before each
/// step, which shows that the snapshot keeps its whole state; set by
/// `AXT_SNAPSHOT_EVERY_STEP=1`, and by the tests.
bool snapshotEveryStep = Platform.environment['AXT_SNAPSHOT_EVERY_STEP'] == '1';

/// A session of a device with its siblings (section 5.14): the answer of
/// each step.
Future<Map<String, Object?>> siblingsOp(
  Map<String, Object?> input,
  BytesOf bytes,
) async {
  final v = input['device']! as Map<String, Object?>;
  var device = await _deviceOf(v, bytes);
  final everyStep = snapshotEveryStep;
  final seed = unhex(v['seed']! as String);
  final steps = <Map<String, Object?>>[];
  for (final step in input['steps']! as List<Object?>) {
    if (everyStep) {
      device = await SetDevice.fromSnapshot(seed, device.snapshot());
    }
    steps.add(await _play(device, step! as Map<String, Object?>, bytes));
  }
  return {'steps': steps};
}
