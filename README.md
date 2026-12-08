# axt_protocol

[![CI](https://github.com/paxel/axt-dart/actions/workflows/ci.yml/badge.svg?branch=summer)](https://github.com/paxel/axt-dart/actions/workflows/ci.yml)
[![Security](https://github.com/paxel/axt-dart/actions/workflows/security.yml/badge.svg?branch=summer)](https://github.com/paxel/axt-dart/actions/workflows/security.yml)
[![CodeQL](https://github.com/paxel/axt-dart/actions/workflows/codeql.yml/badge.svg?branch=summer)](https://github.com/paxel/axt-dart/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/paxel/axt-dart/badge)](https://scorecard.dev/viewer/?uri=github.com/paxel/axt-dart)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=paxel_axt-dart&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=paxel_axt-dart)
[![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fpaxel%2Faxt-dart%2Fsummer%2F.github%2Fbadges%2Fcoverage-dart.json)](coverage-floors.toml)
[![Fuzz](https://github.com/paxel/axt-dart/actions/workflows/fuzz.yml/badge.svg?branch=summer)](https://github.com/paxel/axt-dart/actions/workflows/fuzz.yml)
[![Release](https://img.shields.io/github/v/release/paxel/axt-dart)](https://github.com/paxel/axt-dart/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue)](README.md#licence)

The Dart library of [AXT](https://github.com/paxel/axt) (Avro eXchange Transfer), the open
standard that lets small, independent apps exchange typed records with each other.

Status: in development; 0.1.0, for AXT 0.1.0, is on [pub.dev](https://pub.dev/packages/axt_protocol).

## Conformance

`axt_protocol` conforms to **AXT 0.5.1**, the version of the specification. Its CI runs the
conformance suite of the [AXT 0.5.1 release](https://github.com/paxel/axt/releases/tag/v0.5.1),
pinned by its SHA-256 and checked against its attestation, against the library's own adapter.

It implements the categories every library must implement (`encoding`, `types`, `time`,
`records`, `manifest`, `keys`, `protocol`, `shares`, `bricks`), the transports `file` and
`local`, `sync`, and `qr`: the library builds and checks the text of a QR code; the app draws it
and runs the camera.

## Typed classes

`dart run axt_protocol:generate <description.json...> -o <file>` writes a Dart class for the
type of each description, in the JSON form of `spec/fields.md`, section 10.3; read and write its
records with `TypedCodec` of `package:avro`. The nine example types of AXT 0.4.0, Place among
them, ship generated in `package:axt_protocol/examples.dart`.

## Platforms

Native only: the Dart VM and AOT on Android, iOS and desktop. Flutter web is not supported.

Discovery on the local network (`MdnsDiscovery`, the default of `AxtDiscovery`) sends and receives
Multicast DNS on `dart:io`. On Android the app holds a `WifiManager.MulticastLock` while it
discovers or advertises, and declares `CHANGE_WIFI_MULTICAST_STATE`; on iOS it needs the
entitlement `com.apple.developer.networking.multicast` and declares `_axt._tcp` under
`NSBonjourServices`. An app can plug in its platform's discovery instead, such as NSD on Android
or Bonjour on iOS.

## Two apps on the same phone

A phone cannot scan its own screen, so two apps on one phone exchange over loopback
(AXT `spec/transports.md`, sections 3.4 and 4.8):

- The app the user works in calls `listenSamePhone()`. It listens on `127.0.0.1` and `::1`, and
  its listener's code is a same-phone text: `await listener.code.text()` is a URI with the scheme
  `axt`, which the app hands over as a link. Every exchange starts with a new listener and a new
  text; nothing is advertised and no port is fixed.
- The app hands the text only to the app its user picks: through the system's chooser, or through
  its own list of the apps registered for `axt` (on Android `queryIntentActivities`, with a
  `<queries>` entry, then an explicit intent), and to that app alone. It never hands the text to
  itself, since every app that gets it can connect while the app listens.
- The other app parses the link with `QrPayload.parse` and calls `connectToCode()`. For a text
  whose `samePhone` is true it connects to the loopback addresses alone. A same-phone text never
  joins a device set: for `samePhone && join`, the app tells its user that a device joins by
  scanning a code in person, and `connectToCode()` refuses it.
- The key of a same-phone text is not confirmed in person. Both apps get `PeerConnected` with
  `firstContact` for a key they do not know, and ask their user, showing the other app's name and
  the short fingerprint, before `acceptPeer()`. A known key connects without a question.

While the other app is in front, the listening app runs in the background. On Android it keeps
running as a foreground service for as long as it listens. iOS suspends background apps within
seconds and does not hold the connection; two apps there exchange a file through the share sheet
instead.

## Licence

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT License](LICENSE-MIT), at your option (see [LICENSE](LICENSE)).
