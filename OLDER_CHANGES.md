# Older changes

Versions before the current one, with their release dates.

## [0.4.0] - 2026-12-08

### Added
- The example type Place of AXT 0.4.0 ships generated in `package:axt_protocol/examples.dart` ([axtdrt-1048](https://github.com/paxel/axt-dart/issues/59)).

### Changed
- The library conforms to AXT 0.4.0 and passes its conformance suite, the relation kinds `axt.parent` and `axt.located_at` included ([axtdrt-1047](https://github.com/paxel/axt-dart/issues/58)).

## [0.3.1] - 2026-12-07

### Added
- `discardReceived`, `undeleteReceived`, `keepReceived` and `giveUpReceived` report the user's discard, take back, keep and give up of a received record to the other devices of the set ([axtdrt-1041](https://github.com/paxel/axt-dart/issues/51)).
- The app can take proposals of other apps for the records it shares: `proposals:` handlers on `listen` and `connect`, `proposals()` lists the open ones and `answerProposal` answers them, the reply reaching the proposer now or in its next connection ([axtdrt-1045](https://github.com/paxel/axt-dart/issues/55)).
- A proposal that one device of the set took reaches its other devices, which show it once its record and the share with the proposer are there, keep it unshown until then for up to the holding time, and let the user answer it ([axtdrt-1040](https://github.com/paxel/axt-dart/issues/50), [axtdrt-1046](https://github.com/paxel/axt-dart/issues/57)).

### Fixed
- `changeReceived` passes a list merged per element to the other devices of the set as the elements the user changed, so the sender's later changes to other elements still show there ([axtdrt-1042](https://github.com/paxel/axt-dart/issues/52)).
- A record kept for the user against the sender's deletion or withdrawal is acknowledged `APPLIED` or `WITHDRAWN` in the next live connection with that app once the user gives it up or takes back the removal ([axtdrt-1043](https://github.com/paxel/axt-dart/issues/53)).
- A live connection never resumes a TLS session, in either role ([axtdrt-1039](https://github.com/paxel/axt-dart/issues/49), [axtdrt-1044](https://github.com/paxel/axt-dart/issues/54)).

## [0.3.0] - 2026-12-06

### Added
- `QrPayload` builds the text of an AXT QR code and parses and checks a scanned one, and the library passes the conformance category `qr` ([axtdrt-1030](https://github.com/paxel/axt-dart/issues/39)).
- The devices of one set stamp, merge and exchange the states of records in their live connections; the app reports its user's steps with `create`, `change`, `delete` and `undelete`, and the library passes the conformance category `sync` ([axtdrt-1031](https://github.com/paxel/axt-dart/issues/40)).
- A record, manifest or chain message that another app sends to one device of a set in a live connection or in a file reaches the other devices of the set in their live connections, and the app there gets the record under its sender through `onRecord`; `apply` takes the records of a file of the app's own set as records of the set; a `STALE` of another app gives a record of the set a version above that app's; `changeReceived` and `deleteReceived` report the user's changes to a received record, and the other devices of the set get them through `onRecord` ([axtdrt-1037](https://github.com/paxel/axt-dart/issues/46)).
- The library runs a connection on the local network over TLS 1.3 with its own certificate, `HELLO`, `PING` and the timeouts, and passes the conformance category `local` ([axtdrt-1032](https://github.com/paxel/axt-dart/issues/41)).
- `AxtNode.listen`, `connect` and `connectToCode` open a live connection with another app on the local network: records go through `onRecord` and `currentValue` inside the store's transaction and are acknowledged after it, and `AxtConnection` reports the other app, its offers, answers, acknowledgements and errors as events and answers them by methods ([axtdrt-1033](https://github.com/paxel/axt-dart/issues/42)).
- `AxtDiscovery` advertises the app and finds others on the local network with DNS-SD over Multicast DNS; its default `MdnsDiscovery` runs on `dart:io`, and an app can plug in its platform's own ([axtdrt-1034](https://github.com/paxel/axt-dart/issues/43)).
- A new device joins the device set of the app's user by a join code: `AxtNode.listen(join: true)` gives the code and asks the user about the new device's short fingerprint (`acceptJoin`, `rejectJoin`), `connectToCode(code, join: true)` asks to be added and reports `Joined` or `JoinRejected`, and every connection then sends the set's chain first; `AxtListener.code` is the code to show ([axtdrt-1035](https://github.com/paxel/axt-dart/issues/44)).
- A device whose key another device of its set removed reports `RemovedFromSet` (or `FileResult.removedFromSet`), answers `AxtNode.isRemoved()` with true and signs nothing more: listening, connecting and writing files throw `DEVICE_REJECTED`, and its state stays ([axtdrt-1036](https://github.com/paxel/axt-dart/issues/45)).
- A file carries the description of the type of each extension in its records that the app knows as a reader or got in an earlier file, so a receiver can read the extension ([axtdrt-1029](https://github.com/paxel/axt-dart/issues/38)).
- `TypeDescription.encode`, `decode` and `decodeFrom` turn one value of the type into Avro binary bytes and back, also from another version of the type ([axtdrt-1028](https://github.com/paxel/axt-dart/issues/37)).
- `RecordChange.kind` says whether a received record changed, was deleted, is there again, or was withdrawn ([axtdrt-1027](https://github.com/paxel/axt-dart/issues/36)).

### Fixed
- The patterns of other apps' descriptions are kept compiled up to a bound, so a peer cannot make the app's memory grow without end ([axtdrt-1026](https://github.com/paxel/axt-dart/issues/35)).

### Internal
- The conformance suite is that of AXT v0.3.1, whose specification is still 0.2.0 ([axtdrt-1025](https://github.com/paxel/axt-dart/issues/34)).
- avro ^0.3.0 → ^0.4.0, coverage 1.16.1 → 1.16.2 ([axtdrt-1024](https://github.com/paxel/axt-dart/issues/30)).
- Workflow actions: paxel/gates v1.4.0 → v1.4.1, astral-sh/setup-uv v10.3.3 → v10.4.0, dart-lang/setup-dart v1.8.1 → v1.8.2, ossf/scorecard-action v2.5.0 → v2.6.0, github/codeql-action v4.39.3 → v4.39.5 ([axtdrt-1024](https://github.com/paxel/axt-dart/issues/30)).

## [0.2.0] - 2026-11-23

### Added

- Passes the conformance category `bricks`: descriptions of types are validated, their schemas derived, and record values checked against them, including relations and extensions; patterns run in time linear in the value, so a pattern of another app cannot hang the app ([axtdrt-1015](https://github.com/paxel/axt-dart/issues/18)).
- Relations resolve across senders: `AxtNode.resolve` finds the record a relation points at, also of another sender or of the app itself, following the senders' device sets and joins, and `AxtNode.linkedFrom` lists the relations that point at a record ([axtdrt-1017](https://github.com/paxel/axt-dart/issues/20)).
- Extensions of other apps are carried unchanged when their type is unknown; where the user changed one, it is kept per extension, and merged field by field with the sender's when the app knows the extension's type from its readers ([axtdrt-1018](https://github.com/paxel/axt-dart/issues/21)).
- Relations merge per relation: the relations the user added, changed or removed stay when the sender updates the record ([axtdrt-1019](https://github.com/paxel/axt-dart/issues/22)).
- A record goes to an app of another user without its links unless `OutgoingRecord.withLinks` says a share lets them go along: only its relations to records shared in the same file stay, and its extensions are left out; `writeFile(ownUser: true)` sends every record whole to an app of the own user ([axtdrt-1020](https://github.com/paxel/axt-dart/issues/23)).
- Proposals can add, change or remove single relations and set single fields within an extension; a list proposed whole keeps the elements the proposer's share left out, and a proposal of an element the share left out is not taken ([axtdrt-1021](https://github.com/paxel/axt-dart/issues/24)).
- `dart run axt_protocol:generate` writes typed Dart classes for the types of descriptions, and the eight example types of AXT 0.2.0 ship generated in `package:axt_protocol/examples.dart` ([axtdrt-1022](https://github.com/paxel/axt-dart/issues/25)).

### Changed

- Conforms to AXT 0.2.0 in place of 0.1.0: offers and files of AXT 0.1.0 are no longer read ([axtdrt-1014](https://github.com/paxel/axt-dart/issues/17)).
- Types are given as descriptions: `OutgoingRecord` and the `readers` of `AxtNode.open` take a `TypeDescription`, made from the JSON form of a description, in place of a schema text; files and offers carry descriptions, and an offered type whose description is not valid is declined with `DESCRIPTION_INVALID` ([axtdrt-1016](https://github.com/paxel/axt-dart/issues/19)).

## [0.1.0] - 2026-11-21

### Added

- Conforms to AXT 0.1.0: passes every vector of the categories `encoding`, `types`, `time`, `keys`, `manifest`, `records`, `protocol`, `shares` and `file` of its conformance suite ([axt-1011](https://github.com/paxel/axt/issues/12)).
- Reading AXT files in two steps, `inspect` for a preview of the sender and what fits, then `apply`, which hands each record to the app inside the app's own store transaction ([axtdrt-1003](https://github.com/paxel/axt-dart/issues/4), [axtdrt-1012](https://github.com/paxel/axt-dart/issues/13)).
- Writing AXT files of the records shared with one receiver, with the withdrawals it is owed, or as an export ([axtdrt-1012](https://github.com/paxel/axt-dart/issues/13), [axtdrt-1011](https://github.com/paxel/axt-dart/issues/12)).
- The user's own changes of received records are kept per field or for the whole record, as the app chooses ([axtdrt-1009](https://github.com/paxel/axt-dart/issues/10)).
- Versions as state stamps and record ids as UUIDs of version 7, so versions keep rising after a restore from a backup ([axtdrt-1012](https://github.com/paxel/axt-dart/issues/13)).
