EXAMPLE KEY ONLY - NEVER USE IT FOR REAL ADDONS.

publisher.key      secret Ed25519 signing key (ed25519-secret:<base64>)
publisher.key.pub  its public key (ed25519:<base64>)

This key signs the example addons in ../example-addons so the signing
step can be tried out. Its secret half is published with this project, so
anyone can sign anything with it: a signature made with it proves nothing.

For real addons make your own key, keep the secret file private and off
the server, and sign with it:

  addon-server keygen --out ~/my-publisher.key
  addon-server sign --key ~/my-publisher.key --dir <addon folder>

To re-sign the examples after changing them (raise "release" first):

  addon-server sign --key example-keys/publisher.key --dir example-addons
