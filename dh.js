// This file contains simple classical Diffie-Hellman functions.
// We use Node.js built-in crypto module and the standard modp14 group.
// modp14 is a well-known 2048-bit group from RFC 3526.

import crypto from "node:crypto";

// modp14 keys are 2048 bits, which is 256 bytes.
const dhKeyBytes = 256;

// Create one Diffie-Hellman key pair for one participant.
// We return Base64 text so the keys are easy to send and store.
export function generateDHKeys() {
  // getDiffieHellman gives us the standard modp14 group.
  const dh = crypto.getDiffieHellman("modp14");

  // Make a new private key and the matching public key.
  dh.generateKeys();

  return {
    publicKey: dh.getPublicKey().toString("base64"),
    privateKey: dh.getPrivateKey().toString("base64"),
  };
}

// Combine our private key with the other participant's public key.
// Both participants end up with the same shared secret.
export function computeSharedSecret(privateKey, otherPublicKey) {
  // The private key must be a non-empty Base64 string.
  if (typeof privateKey !== "string" || privateKey.trim() === "") {
    throw new Error("Private key must be a non-empty Base64 string.");
  }

  // The peer public key must be a non-empty Base64 string too.
  if (typeof otherPublicKey !== "string" || otherPublicKey.trim() === "") {
    throw new Error("Peer public key must be a non-empty Base64 string.");
  }

  const cleanPrivateKey = privateKey.trim();
  const cleanPublicKey = otherPublicKey.trim();

  // Only allow real Base64 characters.
  const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/;
  if (!base64Pattern.test(cleanPrivateKey)) {
    throw new Error("Private key must be valid Base64 text.");
  }
  if (!base64Pattern.test(cleanPublicKey)) {
    throw new Error("Peer public key must be valid Base64 text.");
  }

  const privateKeyBuffer = Buffer.from(cleanPrivateKey, "base64");
  const publicKeyBuffer = Buffer.from(cleanPublicKey, "base64");

  // A private key can be shorter than 256 bytes (small numbers use fewer bytes).
  // A peer public key from modp14 must always be exactly 256 bytes.
  if (privateKeyBuffer.length === 0 || privateKeyBuffer.length > dhKeyBytes) {
    throw new Error(`Private key must be 1 to ${dhKeyBytes} bytes.`);
  }
  if (publicKeyBuffer.length !== dhKeyBytes) {
    throw new Error(`Peer public key must be ${dhKeyBytes} bytes.`);
  }

  // Reject the unsafe values 0 and 1. OpenSSL will also reject other bad values.
  const zeroKey = Buffer.alloc(dhKeyBytes, 0);
  const oneKey = Buffer.alloc(dhKeyBytes, 0);
  oneKey[dhKeyBytes - 1] = 1;

  if (publicKeyBuffer.equals(zeroKey) || publicKeyBuffer.equals(oneKey)) {
    throw new Error("Peer public key is not a valid Diffie-Hellman value.");
  }

  try {
    // Build a Diffie-Hellman object with the same standard prime.
    const baseDh = crypto.getDiffieHellman("modp14");
    const prime = baseDh.getPrime();
    const dh = crypto.createDiffieHellman(prime);

    // Load our own private key into the object.
    dh.setPrivateKey(privateKeyBuffer);

    // computeSecret blends our private key with the peer public key.
    const sharedSecretBuffer = dh.computeSecret(publicKeyBuffer);

    // Send the secret back as Base64 text.
    return sharedSecretBuffer.toString("base64");
  } catch (error) {
    // Do not show internal details, only a simple message.
    throw new Error(
      "Could not compute the shared secret. Check the private key and peer public key.",
    );
  }
}
