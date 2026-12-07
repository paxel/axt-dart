/// The Dart library of AXT (Avro eXchange Transfer).
///
/// AXT is the open standard of https://github.com/paxel/axt for small apps to
/// exchange typed records.
library;

export 'src/discovery.dart'
    show Advertising, AxtDiscovery, FoundApp, MdnsDiscovery;
export 'src/errors.dart' show AxtException, ErrorCode;
export 'src/file_reader.dart' show FileRecordResult;
export 'src/live_session.dart' show OfferedType;
export 'src/node.dart'
    show
        AxtConnection,
        AxtListener,
        AxtNode,
        AxtStore,
        ConnectionEnded,
        ConnectionEvent,
        ErrorReceived,
        JoinRejected,
        JoinRequested,
        Joined,
        ManifestReceived,
        OfferAnswered,
        OfferWaiting,
        PeerConnected,
        RecordHandlers,
        RecordsAcknowledged,
        RemovedFromSet,
        FilePreview,
        FileResult,
        Link,
        OutgoingRecord,
        Proposal,
        ProposalHandlers,
        ProposedField,
        RecordAddress,
        RecordChange,
        RecordChangeKind,
        newRecordId;
export 'src/qr.dart' show QrLocal, QrPayload, QrRelay;
export 'src/type_description.dart' show TypeDescription;
export 'src/records.dart'
    show DeleteWithLocalChanges, LocalChanges, Outcome, RecordPolicy;

/// The version of the AXT specification this library conforms to.
const String axtVersion = '0.2.0';
