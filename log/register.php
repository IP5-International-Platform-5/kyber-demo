<?php

require_once __DIR__ . '/cors_headers.php';
require_once __DIR__ . '/config.php';

// Alta de un nodo externo en el log de transparencia (§12.1).
//
// El handshake exige que la identidad del par conste publicada, y hasta ahora
// solo podían constar las tres identidades de este host (`app`, `srv`, `log`),
// porque publishIdentity() partía de una clave privada local. Un nodo ligero
// que corre en otra máquina no tiene identidad aquí: su clave privada es suya
// y no debe pasar por este servidor nunca. Lo único que hace falta publicar es
// la mitad pública.
//
//   POST /log/register
//   {"public_key": "<base64 de la clave ML-DSA-65>",
//    "role": "light",
//    "signature": "<base64 de la firma de posesión>"}
//
// La firma cubre el `node_id` bajo la etiqueta de dominio REGISTRATION_DOMAIN,
// y es lo que distingue publicar *tu* identidad de publicar la de otro. Sin
// ella, el log —que es append-only y no se puede limpiar— quedaría abierto a
// que cualquiera lo llenase de claves que no controla. No es autorización:
// quien tenga un par de claves puede darse de alta, porque esta PoC todavía no
// tiene CA de nodos (punto 8 de conformidad, §17). Lo que da es constancia
// pública de quién entró, que es lo que el protocolo exige aquí.
header('Content-Type: application/json');

// Etiqueta de dominio de la firma de posesión. Cada firma de este nodo dice
// para qué es (§5.2); reutilizar la del transcript permitiría reenviar una
// firma de handshake como si fuera un alta.
if (!defined('REGISTRATION_DOMAIN')) {
    define('REGISTRATION_DOMAIN', 'QSLP1-demo node-registration');
}

// Rol que admite este endpoint. Solo el nodo ligero: los demás roles del
// demostrador tienen su identidad en este host y se publican solos, y abrir el
// alta a `srv` o `log` dejaría que un tercero se anunciase como autoridad.
if (!defined('REGISTRABLE_ROLES')) {
    define('REGISTRABLE_ROLES', 'light');
}

// Tope defensivo antes de pasar bytes a liboqs. La clave pública de ML-DSA-65
// son 1952 bytes y la firma 3309; el margen cubre cualquiera de las dos sin
// dejar pasar un cuerpo absurdo.
if (!defined('MAX_KEY_BYTES')) {
    define('MAX_KEY_BYTES', 8192);
}

/**
 * @param string $body
 *
 * @return void
 */
function responder($body)
{
    log_response($body);
    echo $body;
}

/**
 * @param int $code
 * @param string $error
 * @param array<string, mixed> $extra
 *
 * @return void
 */
function fallar($code, $error, array $extra = [])
{
    http_response_code($code);
    responder(json_encode(array_merge(['error' => $error], $extra), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    fallar(405, 'Método no permitido. Usa POST.');
}

$data = json_decode((string) file_get_contents('php://input'), true);

if (!is_array($data)) {
    fallar(400, 'El cuerpo de la petición no es JSON válido.');
}

foreach (['public_key', 'signature'] as $field) {
    if (!isset($data[$field]) || $data[$field] === '') {
        fallar(400, "Datos incompletos. El campo \"$field\" es obligatorio.");
    }
}

$role = isset($data['role']) && $data['role'] !== '' ? (string) $data['role'] : 'light';

if (!in_array($role, explode(',', REGISTRABLE_ROLES), true)) {
    fallar(400, 'Rol no admitido en el alta: ' . $role, [
        'registrable_roles' => explode(',', REGISTRABLE_ROLES),
    ]);
}

$publicKey = base64_decode(trim((string) $data['public_key']), true);
$signature = base64_decode(trim((string) $data['signature']), true);

if ($publicKey === false || $signature === false) {
    fallar(400, 'La clave pública o la firma no son base64 válido.');
}

if ($publicKey === '' || strlen($publicKey) > MAX_KEY_BYTES || strlen($signature) > MAX_KEY_BYTES) {
    fallar(400, 'La clave pública o la firma no tienen un tamaño admisible.');
}

$nodeId = nodeId($publicKey);

// La prueba de posesión se comprueba ANTES de tocar el log: una entrada no se
// puede retirar, así que lo que no verifica no llega a escribirse.
if (!verifyDomain($publicKey, REGISTRATION_DOMAIN, $nodeId, $signature)) {
    fallar(409, 'La firma no acredita la posesión de la clave privada de esa identidad.', [
        'signed_domain' => REGISTRATION_DOMAIN,
        'signed_message' => $nodeId,
    ]);
}

try {
    $published = publishIdentityKey($publicKey, $role);

    responder(json_encode([
        'node_id' => $nodeId,
        'fingerprint' => identityFingerprint($publicKey),
        'role' => $role,
        'tree_size' => logSize(),
        // Lo que el nodo tiene que guardar y enviar como `identity_log` en el
        // handshake. La prueba se vuelve a pedir aquí cuando haga falta: el
        // árbol crece y una prueba vieja pliega hasta una raíz que ya no es la
        // última.
        'leaf' => $published['leaf'],
        'inclusion' => $published['inclusion'],
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
} catch (Throwable $e) {
    error_log('log/register: ' . $e->getMessage());
    fallar(503, 'No se pudo publicar la identidad en el log. Inténtalo de nuevo.');
}
