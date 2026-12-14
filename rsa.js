// This file contains simple RSA functions for the Secure Note project.
// We use Node.js built-in crypto module, so no extra package is needed.

import crypto from "node:crypto";

// This function creates one RSA key pair (one public key and one private key).
export function generateRSAKeys() {
  // We return a Promise because key generation can take a little time.
  return new Promise((resolve, reject) => {
    // generateKeyPair makes the RSA keys asynchronously (in the background).
    crypto.generateKeyPair(
      "rsa",
      {
        // 2048 bits is a safe size for this project.
        modulusLength: 2048,
        // Public key format: SPKI in PEM text.
        publicKeyEncoding: {
          type: "spki",
          format: "pem",
        },
        // Private key format: PKCS8 in PEM text.
        privateKeyEncoding: {
          type: "pkcs8",
          format: "pem",
        },
      },
      (error, publicKey, privateKey) => {
        // If something goes wrong, reject the Promise with a clear message.
        if (error) {
          reject(new Error("Could not generate RSA keys."));
          return;
        }

        // Give back both keys as PEM text.
        resolve({
          publicKey: publicKey,
          privateKey: privateKey,
        });
      },
    );
  });
}

// This function encrypts a normal message using a public key.
export function encryptMessage(message, publicKey) {
  // The message must be text.
  if (typeof message !== "string" || message.length === 0) {
    throw new Error("Message must be a non-empty string.");
  }

  // Count UTF-8 bytes, not just characters (emoji can use more bytes).
  const messageByteLength = Buffer.byteLength(message, "utf8");
  if (messageByteLength > 190) {
    throw new Error("Message is too long. Maximum size is 190 UTF-8 bytes.");
  }

  // The public key must be text (PEM format).
  if (typeof publicKey !== "string" || publicKey.trim() === "") {
    throw new Error("Public key must be a PEM string.");
  }

  try {
    // Change the message text into bytes before encrypting.
    const messageBuffer = Buffer.from(message, "utf8");

    // publicEncrypt locks the message with the public key.
    // RSA-OAEP with SHA-256 is the padding/hashing setup we use.
    const encryptedBuffer = crypto.publicEncrypt(
      {
        key: publicKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      messageBuffer,
    );

    // Turn the encrypted bytes into Base64 text so it is easy to send/store.
    const encryptedText = encryptedBuffer.toString("base64");
    return encryptedText;
  } catch (error) {
    // Do not expose internal details; give a simple message.
    throw new Error("Could not encrypt the message. Check the public key.");
  }
}

// This function decrypts Base64 ciphertext using a private key.
export function decryptMessage(ciphertext, privateKey) {
  // The encrypted message must be Base64 text.
  if (typeof ciphertext !== "string" || ciphertext.trim() === "") {
    throw new Error("Ciphertext must be a non-empty Base64 string.");
  }

  // The private key must be text (PEM format).
  if (typeof privateKey !== "string" || privateKey.trim() === "") {
    throw new Error("Private key must be a PEM string.");
  }

  try {
    // Change the Base64 text back into encrypted bytes.
    const encryptedBuffer = Buffer.from(ciphertext, "base64");

    // privateDecrypt unlocks the message with the matching private key.
    // It must use the same OAEP and SHA-256 settings as encryption.
    const decryptedBuffer = crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
      },
      encryptedBuffer,
    );

    // Turn the decrypted bytes back into normal text.
    const decryptedText = decryptedBuffer.toString("utf8");
    return decryptedText;
  } catch (error) {
    // Wrong key or bad ciphertext will fail here.
    throw new Error("Could not decrypt the message. Check the private key or ciphertext.");
  }
}
