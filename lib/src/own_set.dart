part of 'node.dart';

/// The app's own device set (`spec/keys.md`, sections 5.1 to 5.4): its
/// chain, the signed additions and removals it applied, in their order.
extension _OwnSet on AxtNode {
  /// The app's chain, as live messages.
  Future<List<Uint8List>> _ownChain() async {
    final stored = await _store.read('chain');
    if (stored == null) return [];
    return (_decode(stored)! as List<Object?>).cast<Uint8List>();
  }

  /// Keeps [chain] as the app's chain; it is sent anew to every app.
  Future<void> _saveOwnChain(List<Uint8List> chain) async {
    await _store.write('chain', _encode(chain));
    for (final key in await _store.list('chainsent/')) {
      await _store.delete(key);
    }
  }

  /// The app's set, by its chain: one sender whose keys are the set's.
  Future<KnownSender> _ownSet() async {
    final own = _hex(publicKey);
    final receiver = DeviceSetReceiver(
      senders: [
        KnownSender(own, current: {own}),
      ],
    );
    await receiver.receiveChain(await _ownChain());
    return receiver.senders.firstWhere(
      (s) => s.current.contains(own) || s.removed.contains(own),
    );
  }

  /// The chain to send first to the app of [peer]: the whole chain in each
  /// of the first three connections with it after the chain last grew
  /// (`spec/protocol.md`, section 3.3), empty otherwise.
  Future<List<Uint8List>> _chainFor(Uint8List peer) async {
    final chain = await _ownChain();
    if (chain.isEmpty) return chain;
    final key = 'chainsent/${_hex(peer)}';
    final stored = await _store.read(key);
    final count = stored == null ? 0 : _decode(stored)! as int;
    if (count >= 3) return const [];
    await _store.write(key, _encode(count + 1));
    return chain;
  }
}

/// The state of a join code while the app shows it: the key of the first
/// `DEVICE_JOIN` it got, for one new device per code (`spec/keys.md`,
/// section 5.2).
final class _JoinCode {
  Uint8List? first;
}
