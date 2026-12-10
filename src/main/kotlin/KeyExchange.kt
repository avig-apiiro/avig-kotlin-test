package crypto.keyexchange

import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.NamedParameterSpec
import javax.crypto.KeyAgreement

/** Finite-field Diffie-Hellman key agreement. */
object DiffieHellman {
    fun agree(peerPublicKey: PublicKey): ByteArray {
        val generator = KeyPairGenerator.getInstance("DH")
        generator.initialize(3072)
        val keyPair: KeyPair = generator.generateKeyPair()

        val agreement = KeyAgreement.getInstance("DiffieHellman")
        agreement.init(keyPair.private)
        agreement.doPhase(peerPublicKey, true)
        return agreement.generateSecret()
    }

    fun keyFactory(): KeyFactory = KeyFactory.getInstance("DiffieHellman")
}

/** Elliptic-curve Diffie-Hellman key agreement. */
object Ecdh {
    fun agree(peerPublicKey: PublicKey): ByteArray {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val keyPair = generator.generateKeyPair()

        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(keyPair.private)
        agreement.doPhase(peerPublicKey, true)
        return agreement.generateSecret()
    }
}

/** Montgomery-curve key agreement over Curve25519 and Curve448. */
object Xdh {
    fun agreeOnX25519(peerPublicKey: PublicKey): ByteArray {
        val generator = KeyPairGenerator.getInstance("X25519")
        val keyPair = generator.generateKeyPair()

        val agreement = KeyAgreement.getInstance("X25519")
        agreement.init(keyPair.private)
        agreement.doPhase(peerPublicKey, true)
        return agreement.generateSecret()
    }

    fun generateX448(): KeyPair {
        val generator = KeyPairGenerator.getInstance("XDH")
        generator.initialize(NamedParameterSpec.X448)
        return generator.generateKeyPair()
    }
}
