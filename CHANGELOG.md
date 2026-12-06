# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0]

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

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
