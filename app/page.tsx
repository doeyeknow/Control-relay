export default function Home() {
  return (
    <main>
      <h1>Control Relay</h1>
      <p>
        A small store-and-forward relay for the Control Launcher&rsquo;s chat
        and walkie-talkie internet path. There are no accounts: a
        device&rsquo;s identity <em>is</em> an Ed25519 keypair, and every
        request is signed with it. Nothing to register with an email, no
        password, no username.
      </p>
      <p>
        Clients encrypt everything end to end with their channel key before
        it reaches this server. The relay stores and forwards opaque
        ciphertext blobs. It can see metadata — which channel, which sender
        key, when, and how large — and nothing else: never message contents,
        never channel keys, never private keys.
      </p>
      <p>
        The client contract lives in <code>PROTOCOL.md</code> in this
        project. The API itself is under <code>/v1</code> and answers JSON.
      </p>
    </main>
  );
}
