package crypto.gost3410

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.cryptopro.CryptoProObjectIdentifiers
import org.bouncycastle.asn1.cryptopro.ECGOST3410NamedCurves
import org.bouncycastle.crypto.digests.GOST3411Digest
import org.bouncycastle.crypto.digests.GOST3411_2012_256Digest
import org.bouncycastle.crypto.generators.ECKeyPairGenerator
import org.bouncycastle.crypto.generators.GOST3410KeyPairGenerator
import org.bouncycastle.crypto.generators.GOST3410ParametersGenerator
import org.bouncycastle.crypto.params.ECGOST3410Parameters
import org.bouncycastle.crypto.params.ECKeyGenerationParameters
import org.bouncycastle.crypto.params.ECNamedDomainParameters
import org.bouncycastle.crypto.params.GOST3410KeyGenerationParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.ECGOST3410Signer
import org.bouncycastle.crypto.signers.ECGOST3410_2012Signer
import org.bouncycastle.crypto.signers.GOST3410Signer
import org.bouncycastle.jcajce.spec.GOST3410ParameterSpec
import org.bouncycastle.jce.ECGOST3410NamedCurveTable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec

private const val STREEBOG_256_OID = "1.2.643.7.1.1.2.2"

fun gost3410WithJca(message: ByteArray): Boolean {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC")
    keyPairGenerator.initialize(GOST3410ParameterSpec("Tc26-Gost-3410-12-256-paramSetA"), SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411-2012-256WITHECGOST3410-2012-256", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val publicKey = KeyFactory.getInstance("ECGOST3410-2012", "BC")
        .generatePublic(X509EncodedKeySpec(keyPair.public.encoded))
    val verifier = Signature.getInstance("GOST3411-2012-256WITHECGOST3410-2012-256", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun gost3410WithJcaNamedCurveTable(message: ByteArray): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC")
    keyPairGenerator.initialize(ECGOST3410NamedCurveTable.getParameterSpec("Tc26-Gost-3410-12-512-paramSetA"))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411-2012-512WITHECGOST3410-2012-512", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun gost3410Legacy2001WithJca(message: ByteArray): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410", "BC")
    keyPairGenerator.initialize(ECGenParameterSpec("GostR3410-2001-CryptoPro-A"))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411WITHECGOST3410", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun gost3410Legacy94WithJca(message: ByteArray): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("GOST3410", "BC")
    keyPairGenerator.initialize(
        org.bouncycastle.jce.spec.GOST3410ParameterSpec(CryptoProObjectIdentifiers.gostR3410_94_CryptoPro_A.id)
    )
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411WITHGOST3410", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun gost3410WithBouncyCastleLightweight(message: ByteArray): Boolean {
    val curveName = "Tc26-Gost-3410-12-256-paramSetA"
    val curveOid = ECGOST3410NamedCurves.getOID(curveName)
    val domainParameters = ECGOST3410Parameters(
        ECNamedDomainParameters(curveOid, ECGOST3410NamedCurves.getByNameX9(curveName)),
        curveOid,
        ASN1ObjectIdentifier(STREEBOG_256_OID)
    )
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(ECKeyGenerationParameters(domainParameters, SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = GOST3411_2012_256Digest()
    val hash = ByteArray(digest.digestSize)
    digest.update(message, 0, message.size)
    digest.doFinal(hash, 0)

    val signer = ECGOST3410_2012Signer()
    signer.init(true, ParametersWithRandom(keyPair.private, SecureRandom()))
    val (r, s) = signer.generateSignature(hash)

    val verifier = ECGOST3410_2012Signer()
    verifier.init(false, keyPair.public)
    return verifier.verifySignature(hash, r, s)
}

fun gost3410Legacy2001WithBouncyCastleLightweight(message: ByteArray): Boolean {
    val curveName = "GostR3410-2001-CryptoPro-A"
    val curveOid = ECGOST3410NamedCurves.getOID(curveName)
    val keyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(
        ECKeyGenerationParameters(ECNamedDomainParameters(curveOid, ECGOST3410NamedCurves.getByNameX9(curveName)), SecureRandom())
    )
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = GOST3411Digest()
    val hash = ByteArray(digest.digestSize)
    digest.update(message, 0, message.size)
    digest.doFinal(hash, 0)

    val signer = ECGOST3410Signer()
    signer.init(true, ParametersWithRandom(keyPair.private, SecureRandom()))
    val (r, s) = signer.generateSignature(hash)

    val verifier = ECGOST3410Signer()
    verifier.init(false, keyPair.public)
    return verifier.verifySignature(hash, r, s)
}

fun gost3410Legacy94WithBouncyCastleLightweight(message: ByteArray): Boolean {
    val parametersGenerator = GOST3410ParametersGenerator()
    parametersGenerator.init(512, 1, SecureRandom())
    val keyPairGenerator = GOST3410KeyPairGenerator()
    keyPairGenerator.init(GOST3410KeyGenerationParameters(SecureRandom(), parametersGenerator.generateParameters()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = GOST3411Digest()
    val hash = ByteArray(digest.digestSize)
    digest.update(message, 0, message.size)
    digest.doFinal(hash, 0)

    val signer = GOST3410Signer()
    signer.init(true, ParametersWithRandom(keyPair.private, SecureRandom()))
    val (r, s) = signer.generateSignature(hash)

    val verifier = GOST3410Signer()
    verifier.init(false, keyPair.public)
    return verifier.verifySignature(hash, r, s)
}

fun gost3410WithBouncyCastlePkixContentSigner(message: ByteArray): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("ECGOST3410-2012", "BC")
    keyPairGenerator.initialize(GOST3410ParameterSpec("Tc26-Gost-3410-12-256-paramSetA"))
    val keyPair = keyPairGenerator.generateKeyPair()

    val contentSigner = JcaContentSignerBuilder("GOST3411-2012-256WITHECGOST3410-2012-256")
        .setProvider("BC")
        .build(keyPair.private)
    contentSigner.outputStream.use { it.write(message) }
    return contentSigner.signature
}

fun gost3410WithCryptoProJcp(message: ByteArray): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("GOST3410_2012_256", "JCP")
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = Signature.getInstance("GOST3411_2012_256withGOST3410_2012_256", "JCP")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}
