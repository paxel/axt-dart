# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.5.0]

### Added
- `listenSamePhone()` listens for another app on the same phone on `127.0.0.1` and `::1`; its code is a same-phone text to hand over as an `axt:` link ([axtdrt-1052](https://github.com/paxel/axt-dart/issues/64)).
- `connectToCode()` takes a same-phone text: it connects to the text's loopback addresses only, and refuses one that is a join code ([axtdrt-1053](https://github.com/paxel/axt-dart/issues/65)).
- The README describes two apps on the same phone: handing over the text to the app the user picks, connecting, the question on first use, and what Android and iOS ask of the app ([axtdrt-1055](https://github.com/paxel/axt-dart/issues/67)).
- `QrPayload.samePhone` tells whether a code is a same-phone text, one with a loopback address in `local` ([axtdrt-1050](https://github.com/paxel/axt-dart/issues/62)).

### Changed
- The library conforms to AXT 0.5.1 and passes its conformance suite; its adapter answers `same_phone` for `parse_qr` ([axtdrt-1050](https://github.com/paxel/axt-dart/issues/62)).
- The code of `listen()` never holds a loopback address: without a network it has no `local`, and `listen()` refuses a loopback `address` ([axtdrt-1051](https://github.com/paxel/axt-dart/issues/63)).
- Discovery keeps loopback out: without a network an advertisement announces nothing, and browsing drops loopback addresses and does not report an app left without addresses ([axtdrt-1054](https://github.com/paxel/axt-dart/issues/66)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
