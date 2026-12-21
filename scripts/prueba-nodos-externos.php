<?php

// Comprueba que el supernodo admite varios nodos ligeros externos.
//
// Un nodo externo es el caso que el demostrador no sabía atender: su par de
// claves no está en `identities/`, su clave privada no pasa por este servidor
// y, hasta que el fijado fue por `node_id`, el segundo que llegaba se llevaba
// un rechazo porque el único hueco ya estaba ocupado.
//
// El guion hace de ese nodo: genera su propio par ML-DSA-65 en memoria, se da
// de alta en el log con una firma de posesión y completa el handshake contra
// /api_server. Después repite con una identidad distinta, que es lo que antes
// fallaba.
//
//   docker compose exec -T php php scripts/prueba-nodos-externos.php [base] [nodos]
//
// `base` por omisión es http://web, que es como se ve nginx desde la red del
// compose. Desde fuera del contenedor, http://localhost:8080.

require_once __DIR__ . '/../libs/kyber_utils.php';
require_once __DIR__ . '/../libs/identity.php';
require_once __DIR__ . '/../libs/canonical.php';
require_once __DIR__ . '/../libs/session_store.php';

$base = rtrim($argv[1] ?? 'http://web', '/');
$howMany = max(2, (int) ($argv[2] ?? 2));

/**
 * Marcador de la prueba. Vive en una estática y no en una global para que el
 * recuento siga siendo opaco al análisis estático: con una global, PHPStan
 * deduce que nadie la toca y da por cierta la comparación del final.
 *
 * @param string|null $outcome 'ok' o 'fail' para anotar; null para consultar
 *
 * @return array{ok: int, fail: int}
 */
function tally($outcome = null)
{
    static $counts = ['ok' => 0, 'fail' => 0];

    if ($outcome !== null) {
        $counts[$outcome]++;
    }

    return $counts;
}

/**
 * @param string $text
 *
 * @return void
 */
function passed($text)
{
    tally('ok');
    echo "  OK    $text\n";
}

/**
 * @param string $text
 * @param string $detail
 *
 * @return void
 */
function failed($text, $detail = '')
{
    tally('fail');
    echo "  FALLO $text\n";

    if ($detail !== '') {
        echo '        ' . substr(str_replace("\n", ' ', $detail), 0, 400) . "\n";
    }
}

/**
 * POST de JSON sin depender de la extensión curl.
 *
 * @param string $url
 * @param array<string, mixed> $payload
 *
 * @return array{code: int, body: array<string, mixed>|null, raw: string}
 */
function postJson($url, array $payload)
{
    $context = stream_context_create([
        'http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/json\r\n",
            'content' => json_encode($payload),
            'timeout' => 20,
            // Las respuestas de error también se leen: un 409 es información,
            // no una excepción.
            'ignore_errors' => true,
        ],
    ]);

    $http_response_header = [];
    $raw = @file_get_contents($url, false, $context);
    $code = 0;

    foreach ($http_response_header as $header) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $header, $m) === 1) {
            $code = (int) $m[1];
        }
    }

    return ['code' => $code, 'body' => json_decode((string) $raw, true), 'raw' => (string) $raw];
}

/**
 * Un nodo ligero externo: par de claves propio, en memoria y nada más.
 *
 * @return array{public: string, private: string, node_id: string}
 */
function newExternalNode()
{
    $sig = new OQS_SIGNATURE(SIG_ALG);
    $public = '';
    $private = '';

    if ($sig->keypair($public, $private) !== OQS_SUCCESS) {
        throw new RuntimeException('No se pudo generar el par de claves del nodo externo');
    }

    return ['public' => $public, 'private' => $private, 'node_id' => nodeId($public)];
}

/**
 * Da de alta al nodo y devuelve su prueba de publicación.
 *
 * @param string $base
 * @param array{public: string, private: string, node_id: string} $node
 *
 * @return array{code: int, body: array<string, mixed>|null, raw: string}
 */
function registerNode($base, array $node)
{
    // La misma etiqueta de dominio que exige el endpoint: la firma dice para
    // qué sirve, y una firma de handshake no vale como alta.
    $proof = signDomain($node['private'], 'QSLP1-demo node-registration', $node['node_id']);

    return postJson($base . '/log/register', [
        'public_key' => base64_encode($node['public']),
        'role' => 'light',
        'signature' => base64_encode($proof),
    ]);
}

/**
 * Handshake completo sin aserciones por el camino: para los casos en que solo
 * interesa con qué código contesta el supernodo. El bucle de arriba lo hace
 * paso a paso porque ahí sí se comprueba cada etapa.
 *
 * @param string $base
 * @param array{public: string, private: string, node_id: string} $node
 * @param array<string, mixed> $identityLog
 *
 * @return array{code: int, body: array<string, mixed>|null, raw: string}
 */
function quickHandshake($base, array $node, array $identityLog)
{
    $nonceClient = random_bytes(32);
    $offer = postJson($base . '/api_server/get_public_key', [
        'client_nonce' => base64_encode($nonceClient),
    ]);

    if (!isset($offer['body']['key_id'])) {
        return $offer;
    }

    $keyId = (string) $offer['body']['key_id'];
    $th1 = transcript1(
        $nonceClient,
        base64_decode((string) $offer['body']['server_nonce'], true),
        $keyId,
        base64_decode((string) $offer['body']['public_key'], true),
        base64_decode((string) $offer['body']['identity'], true),
    );

    $encapsulated = encapsulateSharedSecret((string) $offer['body']['public_key']);
    $th2 = transcript2($th1, $encapsulated['ciphertext'], $node['public']);

    return postJson($base . '/api_server/set_shared_secret', [
        'ciphertext' => base64_encode($encapsulated['ciphertext']),
        'key_id' => $keyId,
        'identity' => base64_encode($node['public']),
        'signature' => base64_encode(signTranscript($node['private'], $th2)),
        'identity_log' => $identityLog,
    ]);
}

echo "== Nodos ligeros externos contra $base ==\n";

$sids = [];
$nodeIds = [];

for ($i = 1; $i <= $howMany; $i++) {
    echo "\n-- Nodo externo $i --\n";
    $node = newExternalNode();
    $nodeIds[] = $node['node_id'];

    // 1. Alta en el log de transparencia.
    $registration = registerNode($base, $node);

    if ($registration['code'] !== 200 || !isset($registration['body']['inclusion'])) {
        failed("el nodo $i se da de alta en el log", $registration['raw']);
        continue;
    }

    passed("el nodo $i se da de alta en el log (entrada nº "
        . (int) $registration['body']['inclusion']['seq'] . ')');

    if (($registration['body']['node_id'] ?? '') === $node['node_id']) {
        passed('el log devuelve el node_id que el nodo deriva de su clave');
    } else {
        failed('el node_id del log no coincide', $registration['raw']);
    }

    $identityLog = [
        'leaf' => $registration['body']['leaf'],
        'inclusion' => $registration['body']['inclusion'],
    ];

    // 2. El alta es idempotente: pedirla otra vez no añade una segunda hoja.
    $again = registerNode($base, $node);

    if (($again['body']['inclusion']['seq'] ?? -1) === ($registration['body']['inclusion']['seq'] ?? -2)) {
        passed('repetir el alta devuelve la misma entrada, no una nueva');
    } else {
        failed('el alta no es idempotente', $again['raw']);
    }

    // 3. M1: el nodo abre el handshake con su nonce.
    $nonceClient = random_bytes(32);
    $offer = postJson($base . '/api_server/get_public_key', [
        'client_nonce' => base64_encode($nonceClient),
    ]);

    if ($offer['code'] !== 200 || !isset($offer['body']['key_id'])) {
        failed("el nodo $i recibe la oferta del supernodo", $offer['raw']);
        continue;
    }

    passed("el nodo $i recibe la oferta firmada del supernodo");

    $keyId = (string) $offer['body']['key_id'];
    $kemPublic = base64_decode((string) $offer['body']['public_key'], true);
    $nonceServer = base64_decode((string) $offer['body']['server_nonce'], true);
    $identityServer = base64_decode((string) $offer['body']['identity'], true);
    $signatureServer = base64_decode((string) $offer['body']['signature'], true);

    // 4. El nodo verifica la firma del supernodo antes de encapsular nada.
    $th1 = transcript1($nonceClient, $nonceServer, $keyId, $kemPublic, $identityServer);

    if (verifyTranscript($identityServer, $th1, $signatureServer)) {
        passed('la firma del supernodo cubre el transcript que el nodo reconstruye');
    } else {
        failed('la firma del supernodo no verifica contra TH1 reconstruido');
        continue;
    }

    // 5. M3: encapsula, firma TH2 y contesta.
    $encapsulated = encapsulateSharedSecret(base64_encode($kemPublic));

    if (isset($encapsulated['error'])) {
        failed('el nodo encapsula el secreto', (string) $encapsulated['error']);
        continue;
    }

    // encapsulateSharedSecret() devuelve el ciphertext crudo y recibe la clave
    // en base64; el transcript cubre el crudo y por el cable va en base64.
    $ciphertext = $encapsulated['ciphertext'];
    $th2 = transcript2($th1, $ciphertext, $node['public']);
    $signatureClient = signTranscript($node['private'], $th2);

    $answer = postJson($base . '/api_server/set_shared_secret', [
        'ciphertext' => base64_encode($ciphertext),
        'key_id' => $keyId,
        'identity' => base64_encode($node['public']),
        'signature' => base64_encode($signatureClient),
        'identity_log' => $identityLog,
    ]);

    if ($answer['code'] !== 200 || !isset($answer['body']['sid'])) {
        failed("el supernodo acepta al nodo externo $i", $answer['raw']);
        continue;
    }

    passed("el supernodo acepta al nodo externo $i y deriva un sid");

    // 6. Los dos extremos tienen que haber llegado al mismo sid y al mismo tag.
    $sid = deriveSid($encapsulated['shared_secret'], $th2);

    if (hash_equals((string) $answer['body']['sid'], $sid)) {
        passed('los dos extremos derivan el mismo sid sin negociarlo');
    } else {
        failed('el sid no coincide', (string) $answer['body']['sid'] . ' vs ' . $sid);
    }

    if (hash_equals((string) $answer['body']['confirmation'], confirmationTag($encapsulated['shared_secret'], $th2))) {
        passed('el tag de FINISHED cuadra en los dos lados');
    } else {
        failed('el tag de FINISHED no cuadra', $answer['raw']);
    }

    if (($answer['body']['client_node_id'] ?? '') === $node['node_id']) {
        passed('el supernodo identifica al nodo por su node_id autocertificante');
    } else {
        failed('el node_id que devuelve el supernodo no es el del nodo', $answer['raw']);
    }

    $sids[] = (string) $answer['body']['sid'];
}

echo "\n-- Conjunto --\n";

if (count($nodeIds) === count(array_unique($nodeIds))) {
    passed('cada nodo externo tiene un node_id distinto');
} else {
    failed('dos nodos externos comparten node_id');
}

// Esto es lo que antes no se podía: más de un nodo ligero admitido a la vez.
if (count($sids) === $howMany) {
    passed("los $howMany nodos externos completan el handshake (antes solo entraba el primero)");
} else {
    failed('no todos los nodos externos completaron el handshake', count($sids) . " de $howMany");
}

if (count($sids) === count(array_unique($sids))) {
    passed('cada nodo externo obtiene una sesión distinta');
} else {
    failed('dos nodos externos comparten sid');
}

// Y el alta tiene que rechazar a quien no posee la clave privada.
$impostor = newExternalNode();
$victim = newExternalNode();
$badProof = signDomain($impostor['private'], 'QSLP1-demo node-registration', $victim['node_id']);
$spoofed = postJson($base . '/log/register', [
    'public_key' => base64_encode($victim['public']),
    'role' => 'light',
    'signature' => base64_encode($badProof),
]);

if ($spoofed['code'] === 409) {
    passed('el alta rechaza publicar una clave ajena sin prueba de posesión');
} else {
    failed('el alta acepta una clave ajena', $spoofed['code'] . ' ' . $spoofed['raw']);
}

$wrongRole = postJson($base . '/log/register', [
    'public_key' => base64_encode($impostor['public']),
    'role' => 'srv',
    'signature' => base64_encode(signDomain($impostor['private'], 'QSLP1-demo node-registration', $impostor['node_id'])),
]);

if ($wrongRole['code'] === 400) {
    passed('el alta no deja que un nodo se anuncie como autoridad');
} else {
    failed('el alta admite el rol srv', $wrongRole['code'] . ' ' . $wrongRole['raw']);
}

// Sustituir el fichero fijado de un nodo ya conocido tiene que seguir
// rechazándose, y dejando constancia: es la rama que cambió al pasar del
// `app.pinned` único al registro por `node_id`.
$victimNode = newExternalNode();
$registered = registerNode($base, $victimNode);

if (isset($registered['body']['inclusion'])) {
    $log = ['leaf' => $registered['body']['leaf'], 'inclusion' => $registered['body']['inclusion']];
    $first = quickHandshake($base, $victimNode, $log);

    if (($first['body']['sid'] ?? '') !== '') {
        passed('un nodo recién dado de alta queda fijado al completar el handshake');
    } else {
        failed('el nodo no completó el primer handshake', $first['raw']);
    }

    // Se falsea el registro local: el fichero de ese node_id pasa a guardar la
    // clave de otro nodo.
    $otherNode = newExternalNode();
    pinIdentity($victimNode['node_id'], $otherNode['public']);

    $second = quickHandshake($base, $victimNode, $log);

    if ($second['code'] === 409) {
        passed('un fichero fijado sustituido hace que el handshake se rechace (409)');
    } else {
        failed('la sustitución del fichero fijado no se rechaza', $second['code'] . ' ' . $second['raw']);
    }

    if (isset($second['body']['authority_act']['seq'])) {
        passed('el rechazo queda escrito como acto de autoridad (§12.2)');
    } else {
        failed('el rechazo no deja acto de autoridad', $second['raw']);
    }

    // Se deja el registro como estaba, para no dejar un nodo marcado a medias.
    pinIdentity($victimNode['node_id'], $victimNode['public']);
    $third = quickHandshake($base, $victimNode, $log);

    if (($third['body']['sid'] ?? '') !== '') {
        passed('restaurado el fichero, el mismo nodo vuelve a ser admitido');
    } else {
        failed('el nodo no se recupera tras restaurar su fichero', $third['raw']);
    }
} else {
    failed('no se pudo dar de alta el nodo de la prueba de sustitución', $registered['raw']);
}

$counts = tally();
echo "\n== {$counts['ok']} OK, {$counts['fail']} fallos ==\n";
exit($counts['fail'] === 0 ? 0 : 1);
