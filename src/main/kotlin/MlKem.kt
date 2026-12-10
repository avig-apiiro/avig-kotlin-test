package crypto.mlkem

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.NamedParameterSpec
import javax.crypto.KEM
import javax.net.ssl.SSLParameters

/** ML-KEM (FIPS 203) key encapsulation. */
object MlKem {
    fun generate768(): KeyPair {
        val generator = KeyPairGenerator.getInstance("ML-KEM")
        generator.initialize(NamedParameterSpec.ML_KEM_768)
        return generator.generateKeyPair()
    }

    fun generate1024(): KeyPair = KeyPairGenerator.getInstance("ML-KEM-1024").generateKeyPair()

    fun encapsulate(keyPair: KeyPair): KEM.Encapsulated {
        val keyEncapsulation = KEM.getInstance("ML-KEM-512")
        return keyEncapsulation.newEncapsulator(keyPair.public).encapsulate()
    }
}

/** Post-quantum hybrid key exchange for TLS 1.3. */
object HybridKeyExchange {
    fun hybridOnly(parameters: SSLParameters): SSLParameters {
        parameters.namedGroups = arrayOf("X25519MLKEM768")
        return parameters
    }
}
