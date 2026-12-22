<?php

/**
 * Long-lived signing identity and handshake transcript.
 *
 * Ephemeral KEM keys stop anyone decrypting yesterday's traffic. They do
 * nothing against someone sitting in the middle *today*: the server's ephemeral
 * public key travels in the clear, so an attacker swaps it for their own and
 * proxies the whole exchange. Signing that key with a long-lived identity is
 * what closes it (QSLP/1 §7.2).
 *
 * Note the deliberate asymmetry with the session store: a signing key is
 * *meant* to outlive the session, so it lives on disk with 0600 (§5.2, §15.4).
 * The shared secret is not, and never touches disk.
 */

if (!defined('SIG_ALG')) {
    define('SIG_ALG', 'ML-DSA-65');
}

if (!defined('IDENTITY_DIR')) {
    define('IDENTITY_DIR', __DIR__ . '/../identities');
}

/**
 * Load this side's identity, creating it on first use.
 *
 * @param string $side "app", "srv" o "log"
 *
 * @return array{public: string, private: string} Raw key material
 */
function loadOrCreateIdentity($side)
{
    if (!in_array($side, ['app', 'srv', 'log'], true)) {
        // Lista cerrada: este parámetro forma parte de un nombre de fichero, y
        // los tres roles del demostrador son los únicos que tienen identidad.
        throw new InvalidArgumentException('Rol de identidad desconocido: ' . $side);
    }

    $pub = IDENTITY_DIR . "/$side.pub";
    $sec = IDENTITY_DIR . "/$side.key";

    if (is_file($pub) && is_file($sec)) {
        return [
            'public' => base64_decode(trim(file_get_contents($pub)), true),
            'private' => base64_decode(trim(file_get_contents($sec)), true),
        ];
    }

    if (!is_dir(IDENTITY_DIR) && !@mkdir(IDENTITY_DIR, 0700, true) && !is_dir(IDENTITY_DIR)) {
        throw new RuntimeException('Cannot create the identity directory');
    }

    $sig = new OQS_SIGNATURE(SIG_ALG);
    $public = '';
    $private = '';

    if ($sig->keypair($public, $private) !== OQS_SUCCESS) {
        throw new RuntimeException('Could not generate the signing identity');
    }

    file_put_contents($pub, base64_encode($public));
    file_put_contents($sec, base64_encode($private));
    // The private half is the whole point of an identity: if a third party can
    // sign in your name there is no non-repudiation, only a claim (§5.2).
    @chmod($sec, 0600);
    @chmod($pub, 0644);

    return ['public' => $public, 'private' => $private];
}

/**
 * Short, readable form of a public identity, for a human to compare.
 *
 * @param string $publicKey Raw ML-DSA public key
 *
 * @return string 16 hex characters in groups of four
 */
function identityFingerprint($publicKey)
{
    $digest = hash('sha3-256', 'QSLP1-demo identity' . $publicKey, true);

    return implode(' ', str_split(bin2hex(substr($digest, 0, 8)), 4));
}

/**
 * Length-prefixed concatenation, so that no field can be read as another.
 *
 * QSLP/1 uses JCS over JSON (§6.1); this demo uses explicit lengths instead,
 * which is simpler and has the same property that matters here: one and only
 * one byte string per set of fields.
 */
function bind(array $parts)
{
    $out = '';
    foreach ($parts as $part) {
        $out .= pack('N', strlen($part)) . $part;
    }

    return $out;
}

/**
 * TH1 — covers the server's offer. What its signature commits to.
 */
function transcript1($nonceClient, $nonceServer, $keyId, $kemPublicKey, $identityServer)
{
    return hash('sha3-256', 'QSLP1-demo TH1' . bind([
        $nonceClient, $nonceServer, $keyId, $kemPublicKey, $identityServer,
    ]), true);
}

/**
 * TH2 — adds the client's answer. Chains to TH1, so a reply cannot be lifted
 * out of one handshake and replayed into another.
 */
function transcript2($th1, $ciphertext, $identityClient)
{
    return hash('sha3-256', 'QSLP1-demo TH2' . $th1 . bind([$ciphertext, $identityClient]), true);
}

/**
 * @return string Raw signature
 */
function signTranscript($privateKey, $transcriptHash)
{
    $sig = new OQS_SIGNATURE(SIG_ALG);
    $signature = '';

    if ($sig->sign($signature, $transcriptHash, $privateKey) !== OQS_SUCCESS) {
        throw new RuntimeException('Signing failed');
    }

    return $signature;
}

/**
 * @return bool Whether the signature is valid for this transcript and identity.
 */
function verifyTranscript($publicKey, $transcriptHash, $signature)
{
    if ($publicKey === '' || $signature === '') {
        return false;
    }

    try {
        $sig = new OQS_SIGNATURE(SIG_ALG);

        return $sig->verify($transcriptHash, $signature, $publicKey) === OQS_SUCCESS;
    } catch (Throwable $e) {
        // A malformed key or signature throws rather than returning a status.
        return false;
    }
}

/**
 * Confirmation tag: proof that this side derived the same keys from the same
 * transcript. QSLP/1 §7.5 sends it as FINISHED.
 */
function confirmationTag($sharedSecret, $th2)
{
    $kConf = hash_hkdf('sha3-256', $sharedSecret, 32, 'QSLP1 conf' . $th2);

    return bin2hex(substr(hash_hmac('sha3-256', $th2, $kConf, true), 0, 16));
}

/**
 * Firma un mensaje bajo una etiqueta de dominio explícita.
 *
 * Cada firma que hace este nodo se compromete con *para qué* es: un transcript
 * de handshake, un receipt_core, un acuse de recibo, un checkpoint del diario.
 * Sin esa etiqueta, la misma clave firma cuatro clases de afirmación sobre
 * bytes que el atacante influye, y una firma tomada de un contexto se puede
 * reenviar como si fuera de otro. La etiqueta es barata; la confusión entre
 * protocolos no lo es.
 *
 * @param string $privateKey Clave privada ML-DSA cruda
 * @param string $domain Etiqueta de contexto, p. ej. "QSLP1-demo RC"
 * @param string $message Bytes con los que se compromete
 *
 * @return string Firma cruda
 */
function signDomain($privateKey, $domain, $message)
{
    return signTranscript($privateKey, hash('sha3-256', $domain . $message, true));
}

/**
 * @param string $publicKey Clave pública ML-DSA cruda
 * @param string $domain Etiqueta de contexto bajo la que se tuvo que firmar
 * @param string $message Bytes que la firma tiene que cubrir
 * @param string $signature Firma cruda
 *
 * @return bool
 */
function verifyDomain($publicKey, $domain, $message, $signature)
{
    return verifyTranscript($publicKey, hash('sha3-256', $domain . $message, true), $signature);
}

/**
 * Directorio donde se fijan las identidades de los pares ya conocidos.
 *
 * Un fichero por nodo, no uno por rol. El demostrador nació hablando con un
 * único cliente, y mientras el fijado vivió en `app.pinned` el segundo nodo
 * ligero que llegara se llevaba un rechazo aunque fuera legítimo: la identidad
 * «había cambiado» porque solo cabía una. Para admitir varios nodos el índice
 * tiene que ser el `node_id`, que se deriva de la propia clave pública y por
 * tanto no se puede reclamar sin tenerla (§5.3).
 *
 * @return string
 */
function pinnedDir()
{
    return IDENTITY_DIR . '/pinned';
}

/**
 * ¿Tiene esta cadena la forma de un `node_id`?
 *
 * Se comprueba antes de construir ninguna ruta con ella. Aquí el `node_id`
 * siempre se deriva de la clave pública ofrecida, así que no debería llegar
 * nunca desde la red, pero un identificador que acaba formando parte de un
 * nombre de fichero se valida igual: es lo que separa un fallo de un `../`.
 *
 * @param string $nodeId
 *
 * @return bool
 */
function isNodeId($nodeId)
{
    // base32 sin relleno sobre el alfabeto RFC 4648 en mayúsculas, que es lo
    // que produce nodeId() en canonical.php.
    return is_string($nodeId) && preg_match('/^ip5:[A-Z2-7]{26}$/', $nodeId) === 1;
}

/**
 * Ruta del fichero donde se fija la identidad de un nodo.
 *
 * @param string $nodeId
 *
 * @return string
 */
function pinnedPath($nodeId)
{
    if (!isNodeId($nodeId)) {
        throw new InvalidArgumentException('No tiene forma de node_id: ' . $nodeId);
    }

    // Los dos puntos de "ip5:" no valen en todos los sistemas de ficheros, y el
    // prefijo no distingue nada: todos los nodos de esta red lo llevan.
    return pinnedDir() . '/' . substr($nodeId, 4) . '.pub';
}

/**
 * La identidad que este nodo tiene fijada para un par, si ya lo conoce.
 *
 * @param string $nodeId
 *
 * @return string|null Clave pública cruda, o null si es la primera vez
 */
function pinnedIdentity($nodeId)
{
    $path = pinnedPath($nodeId);

    if (!is_file($path)) {
        return null;
    }

    $raw = base64_decode(trim((string) file_get_contents($path)), true);

    return $raw === false ? null : $raw;
}

/**
 * Fija la identidad de un par la primera vez que se la ve.
 *
 * @param string $nodeId
 * @param string $publicKey Clave pública ML-DSA cruda
 *
 * @return bool Si quedó escrita
 */
function pinIdentity($nodeId, $publicKey)
{
    $path = pinnedPath($nodeId);
    $dir = pinnedDir();

    if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
        throw new RuntimeException('No se puede crear el directorio de identidades fijadas: ' . $dir);
    }

    // Solo la mitad pública, así que 0644: lo que importa es que no se pueda
    // sustituir, no que no se pueda leer.
    return @file_put_contents($path, base64_encode($publicKey), LOCK_EX) !== false;
}

/**
 * Cuántos nodos tiene fijados este nodo. Para diagnóstico y para las pruebas.
 *
 * @return int
 */
function pinnedCount()
{
    $dir = pinnedDir();

    if (!is_dir($dir)) {
        return 0;
    }

    return count(glob($dir . '/*.pub') ?: []);
}
