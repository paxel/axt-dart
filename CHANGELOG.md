# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.1]

### Added
- `discardReceived`, `undeleteReceived`, `keepReceived` and `giveUpReceived` report the user's discard, take back, keep and give up of a received record to the other devices of the set ([axtdrt-1041](https://github.com/paxel/axt-dart/issues/51)).
- The app can take proposals of other apps for the records it shares: `proposals:` handlers on `listen` and `connect`, `proposals()` lists the open ones and `answerProposal` answers them, the reply reaching the proposer now or in its next connection ([axtdrt-1045](https://github.com/paxel/axt-dart/issues/55)).
- A proposal that one device of the set took reaches its other devices, which show it once its record and the share with the proposer are there, keep it unshown until then for up to the holding time, and let the user answer it ([axtdrt-1040](https://github.com/paxel/axt-dart/issues/50), [axtdrt-1046](https://github.com/paxel/axt-dart/issues/57)).

### Fixed
- `changeReceived` passes a list merged per element to the other devices of the set as the elements the user changed, so the sender's later changes to other elements still show there ([axtdrt-1042](https://github.com/paxel/axt-dart/issues/52)).
- A record kept for the user against the sender's deletion or withdrawal is acknowledged `APPLIED` or `WITHDRAWN` in the next live connection with that app once the user gives it up or takes back the removal ([axtdrt-1043](https://github.com/paxel/axt-dart/issues/53)).
- A live connection never resumes a TLS session, in either role ([axtdrt-1039](https://github.com/paxel/axt-dart/issues/49), [axtdrt-1044](https://github.com/paxel/axt-dart/issues/54)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
