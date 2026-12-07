package crypto.ecdsa

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import aws.sdk.kotlin.services.kms.KmsClient
import aws.sdk.kotlin.services.kms.model.MessageType
import aws.sdk.kotlin.services.kms.model.SignRequest
import aws.sdk.kotlin.services.kms.model.SigningAlgorithmSpec
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.PublicKeyVerify
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.signature.EcdsaParameters
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.SignatureConfig
import com.google.crypto.tink.subtle.EcdsaSignJce
import com.google.crypto.tink.subtle.EcdsaVerifyJce
import com.google.crypto.tink.subtle.EllipticCurves
import com.google.crypto.tink.subtle.Enums
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256
import fr.acinq.secp256k1.Secp256k1
import io.jsonwebtoken.Jwts
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.DSADigestSigner
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jose4j.jwk.EcJwkGenerator
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature
import org.web3j.crypto.Keys
import org.web3j.crypto.Sign
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import com.nimbusds.jose.crypto.ECDSASigner as NimbusEcdsaSigner
import org.jose4j.keys.EllipticCurves as Jose4jEllipticCurves

private val sampleMessage = "sample message".toByteArray()

private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

fun ecdsaWithJca(): Boolean {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(ECGenParameterSpec("secp256r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(keyPair.private)
    signer.update(sampleMessage)
    val signature = signer.sign()
    val verifier = Signature.getInstance("SHA256withECDSA")
    verifier.initVerify(keyPair.public)
    verifier.update(sampleMessage)
    return verifier.verify(signature)
}

fun ecdsaWithJcaP1363Format(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(ECGenParameterSpec("secp384r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA384withECDSAinP1363Format")
    signer.initSign(keyPair.private)
    signer.update(sampleMessage)
    return signer.sign()
}

fun ecdsaWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECDSA", "BC")
    keyPairGenerator.initialize(ECGenParameterSpec("secp256k1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val publicKey = KeyFactory.getInstance("ECDSA", "BC").generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val signer = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC")
    signer.initSign(keyPair.private)
    signer.update(sampleMessage)
    val signature = signer.sign()
    val verifier = Signature.getInstance("SHA256withPLAIN-ECDSA", "BC")
    verifier.initVerify(publicKey)
    verifier.update(sampleMessage)
    check(verifier.verify(signature))
    return signature
}

fun ecdsaDeterministicWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EC", "BC")
    keyPairGenerator.initialize(ECGenParameterSpec("P-256"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withECDDSA", "BC")
    signer.initSign(keyPair.private)
    signer.update(sampleMessage)
    return signer.sign()
}

fun ecdsaWithBouncyCastleLightweight(): Boolean {
    val domain = ECDomainParameters(ECNamedCurveTable.getByName("secp256r1"))
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(ECKeyGenerationParameters(domain, SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val messageHash = sha256(sampleMessage)
    val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
    signer.init(true, keyPair.private)
    val (r, s) = signer.generateSignature(messageHash)
    val verifier = ECDSASigner()
    verifier.init(false, keyPair.public)
    return verifier.verifySignature(messageHash, r, s)
}

fun ecdsaWithBouncyCastleDsaDigestSigner(): ByteArray {
    val domain = ECDomainParameters(CustomNamedCurves.getByName("secp256k1"))
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(ECKeyGenerationParameters(domain, SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = DSADigestSigner(ECDSASigner(), SHA256Digest())
    signer.init(true, ParametersWithRandom(keyPair.private, SecureRandom()))
    signer.update(sampleMessage, 0, sampleMessage.size)
    return signer.generateSignature()
}

fun ecdsaWithAndroidKeystore(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    val keySpec = KeyGenParameterSpec.Builder("ecdsa-key", KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
        .build()
    keyPairGenerator.initialize(keySpec)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(keyPair.private)
    signer.update(sampleMessage)
    return signer.sign()
}

fun ecdsaWithTinkKeyTemplate(): ByteArray {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256"))
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    val signature = signer.sign(sampleMessage)
    val verifier = privateHandle.publicKeysetHandle.getPrimitive(RegistryConfiguration.get(), PublicKeyVerify::class.java)
    verifier.verify(signature, sampleMessage)
    return signature
}

fun ecdsaWithTinkPredefinedParameters(): ByteArray {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.ECDSA_P384)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(sampleMessage)
}

fun ecdsaWithTinkParameters(): ByteArray {
    SignatureConfig.register()
    val parameters = EcdsaParameters.builder()
        .setCurveType(EcdsaParameters.CurveType.NIST_P256)
        .setHashType(EcdsaParameters.HashType.SHA256)
        .setSignatureEncoding(EcdsaParameters.SignatureEncoding.IEEE_P1363)
        .setVariant(EcdsaParameters.Variant.NO_PREFIX)
        .build()
    val privateHandle = KeysetHandle.generateNew(parameters)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(sampleMessage)
}

fun ecdsaWithTinkSubtle(): ByteArray {
    val keyPair = EllipticCurves.generateKeyPair(EllipticCurves.CurveType.NIST_P256)
    val signer = EcdsaSignJce(keyPair.private as ECPrivateKey, Enums.HashType.SHA256, EllipticCurves.EcdsaEncoding.DER)
    val signature = signer.sign(sampleMessage)
    val verifier = EcdsaVerifyJce(keyPair.public as ECPublicKey, Enums.HashType.SHA256, EllipticCurves.EcdsaEncoding.DER)
    verifier.verify(signature, sampleMessage)
    return signature
}

fun ecdsaWithCryptographyKotlin(): ByteArray {
    val ecdsa = CryptographyProvider.Default.get(ECDSA)
    val keyPair = ecdsa.keyPairGenerator(EC.Curve.P256).generateKeyBlocking()
    val signature = keyPair.privateKey
        .signatureGenerator(SHA256, ECDSA.SignatureFormat.DER)
        .generateSignatureBlocking(sampleMessage)
    keyPair.publicKey
        .signatureVerifier(SHA256, ECDSA.SignatureFormat.DER)
        .verifySignatureBlocking(sampleMessage, signature)
    return signature
}

fun ecdsaWithNimbusJoseJwt(): String {
    val jwk = ECKeyGenerator(Curve.P_256).keyID("ecdsa-key").generate()
    val header = JWSHeader.Builder(JWSAlgorithm.ES256).keyID(jwk.keyID).build()
    val jwsObject = JWSObject(header, Payload("sample message"))
    jwsObject.sign(NimbusEcdsaSigner(jwk))
    check(jwsObject.verify(ECDSAVerifier(jwk.toPublicJWK())))
    return jwsObject.serialize()
}

fun ecdsaWithJjwt(): String {
    val keyPair = Jwts.SIG.ES256.keyPair().build()
    val token = Jwts.builder()
        .subject("sample-subject")
        .signWith(keyPair.private, Jwts.SIG.ES256)
        .compact()
    Jwts.parser().verifyWith(keyPair.public).build().parseSignedClaims(token)
    return token
}

fun ecdsaWithAuth0JavaJwt(): String {
    val keyPairGenerator = KeyPairGenerator.getInstance("EC")
    keyPairGenerator.initialize(ECGenParameterSpec("secp256r1"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val algorithm = Algorithm.ECDSA256(keyPair.public as ECPublicKey, keyPair.private as ECPrivateKey)
    val token = JWT.create().withIssuer("sample-issuer").sign(algorithm)
    JWT.require(algorithm).build().verify(token)
    return token
}

fun ecdsaWithJose4j(): String {
    val jwk = EcJwkGenerator.generateJwk(Jose4jEllipticCurves.P256)
    val jws = JsonWebSignature()
    jws.payload = "sample message"
    jws.key = jwk.privateKey
    jws.algorithmHeaderValue = AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256
    return jws.compactSerialization
}

fun ecdsaWithSecp256k1Kmp(): Boolean {
    val privateKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
    check(Secp256k1.secKeyVerify(privateKey))
    val publicKey = Secp256k1.pubkeyCreate(privateKey)
    val messageHash = sha256(sampleMessage)
    val signature = Secp256k1.sign(messageHash, privateKey)
    return Secp256k1.verify(signature, messageHash, publicKey)
}

fun ecdsaWithWeb3j(): BigInteger {
    val keyPair = Keys.createEcKeyPair()
    val signatureData = Sign.signMessage(sampleMessage, keyPair)
    return Sign.signedMessageToKey(sampleMessage, signatureData)
}

suspend fun ecdsaWithAwsKmsKotlinSdk(keyId: String): ByteArray? {
    KmsClient { region = "us-east-1" }.use { kms ->
        val request = SignRequest {
            this.keyId = keyId
            message = sha256(sampleMessage)
            messageType = MessageType.Digest
            signingAlgorithm = SigningAlgorithmSpec.EcdsaSha256
        }
        return kms.sign(request).signature
    }
}
