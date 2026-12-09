<?php
// Altas desde la landing del QR (/regalo/): newsletter o lanzamiento de Jano.
// Guarda el alta como «pendiente» y envía el enlace de confirmación (doble opt-in).
// La página lo llama con fetch y recibe JSON; sin JavaScript, redirige a una página de gracias.
declare(strict_types=1);
date_default_timezone_set('Europe/Madrid');
mb_internal_encoding('UTF-8');

$config = require __DIR__ . '/privado/config.php';
$gift   = require __DIR__ . '/privado/regalo.php';
const MIN_SECONDS = 2;
const MAX_SECONDS = 4 * 3600;
$ajax = str_contains((string) ($_SERVER['HTTP_ACCEPT'] ?? ''), 'application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: /regalo/', true, 303);
    exit;
}

function field(string $name, int $max = 200): string
{
    return trim(preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_substr((string) ($_POST[$name] ?? ''), 0, $max)));
}

function done(): void
{
    global $ajax;
    if ($ajax) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => true]);
    } else {
        header('Location: /regalo/gracias/', true, 303);
    }
    exit;
}

function fail(array $errors): void
{
    global $ajax;
    http_response_code(422);
    if ($ajax) {
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'errors' => $errors], JSON_UNESCAPED_UNICODE);
        exit;
    }
    $items = '<ul>' . implode('', array_map(fn($e) => '<li>' . htmlspecialchars($e) . '</li>', $errors)) . '</ul>';
    echo str_replace('{ERRORES}', $items, file_get_contents(__DIR__ . '/privado/plantilla-regalo-error.html'));
    exit;
}

function send(string $to, string $from, string $subject, string $body): bool
{
    $headers = ['From: Jorge Laborda <' . $from . '>', 'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: 8bit'];
    return mail($to, mb_encode_mimeheader($subject, 'UTF-8', 'B'), $body, implode("\r\n", $headers), '-f' . $from);
}

// Antispam: mismas trampas que el formulario de herramientas.
if (field('empresa_web') !== '') {
    done(); // se finge éxito para no dar pistas a los bots
}
$origin = $_SERVER['HTTP_ORIGIN'] ?? ($_SERVER['HTTP_REFERER'] ?? '');
if ($origin !== '' && parse_url($origin, PHP_URL_HOST) !== $config['host']) {
    fail(['El formulario debe enviarse desde ' . $config['host'] . '.']);
}
$t = field('t', 20);
$s = field('s', 80);
if ($t === '' || !ctype_digit($t) || !hash_equals(hash_hmac('sha256', $t, $config['secret']), $s)) {
    fail(['No se ha podido verificar el formulario. Recarga la página y vuelve a intentarlo.']);
}
$elapsed = time() - (int) $t;
if ($elapsed < MIN_SECONDS) {
    fail(['Demasiado rápido incluso para un bot. Espera un segundo y vuelve a intentarlo.']);
}
if ($elapsed > MAX_SECONDS) {
    fail(['El formulario ha caducado. Recarga la página y vuelve a intentarlo.']);
}
$ipHash = hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '') . $config['secret']);
$limitFile = __DIR__ . '/privado/limites/r' . substr($ipHash, 0, 31);
$recent = is_file($limitFile) ? array_filter(array_map('intval', explode("\n", (string) file_get_contents($limitFile))),
    fn($ts) => $ts > time() - 3600) : [];
// En la sala mucha gente comparte la wifi (misma IP): límite alto.
if (count($recent) >= 120) {
    fail(['Demasiados envíos desde esta red. Inténtalo en un rato.']);
}

$lista  = field('lista', 20);
$email  = mb_strtolower(field('email', 160));
$sector = field('sector', 40);
$source = preg_replace('/[^a-z0-9-]/', '', field('origen', 40)) ?: 'qr';

$errors = [];
if (!isset($gift['listas'][$lista])) {
    $errors[] = 'La lista indicada no existe.';
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = 'Ese correo no parece válido. ¿Le falta la @ o el punto?';
}
if (($_POST['privacidad'] ?? '') !== '1') {
    $errors[] = 'Marca la casilla de consentimiento para que pueda escribirte.';
}
if ($sector !== '' && !in_array($sector, $gift['sectores'], true)) {
    $errors[] = 'Elige un tipo de negocio de la lista.';
}
if ($errors) {
    fail($errors);
}
$recent[] = time();
@file_put_contents($limitFile, implode("\n", $recent), LOCK_EX);

// Registro: fecha;email;lista;sector;origen;estado (pendiente hasta que confirma)
$fh = fopen($gift['csv'], 'a');
if ($fh) {
    flock($fh, LOCK_EX);
    fputcsv($fh, [date('Y-m-d H:i:s'), $email, $lista, $sector, $source, 'pendiente'], ';');
    fclose($fh);
}

[$subject, $intro] = $gift['listas'][$lista];
$key  = hash_hmac('sha256', $lista . '|' . $email, $config['secret']);
$link = 'https://' . $config['host'] . '/confirmar.php?l=' . $lista . '&e=' . rawurlencode($email) . '&k=' . $key;
$body = ['Hola:', '', $intro, '', $link, '',
    'Si no has sido tú, ignora este correo y no volveré a escribirte.', '', 'Un saludo,', 'Jorge Laborda'];
if (!send($email, $gift['from'], $subject, implode("\n", $body))) {
    fail(['No he podido enviarte el correo de confirmación. Inténtalo de nuevo en un rato.']);
}
send($config['bcc'], $config['from'], "Nueva alta ($lista, $source): $email",
    "Email: $email\nLista: $lista\nSector: $sector\nEstado: pendiente de confirmar\nFecha: " . date('d/m/Y H:i'));

done();
