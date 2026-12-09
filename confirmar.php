<?php
// Confirma una alta (doble opt-in) desde el enlace del email.
declare(strict_types=1);
date_default_timezone_set('Europe/Madrid');
$config = require __DIR__ . '/privado/config.php';
$gift   = require __DIR__ . '/privado/regalo.php';

$lista = (string) ($_GET['l'] ?? '');
$email = mb_strtolower(trim((string) ($_GET['e'] ?? '')));
$key   = (string) ($_GET['k'] ?? '');
if (!isset($gift['listas'][$lista]) || !filter_var($email, FILTER_VALIDATE_EMAIL)
    || !hash_equals(hash_hmac('sha256', $lista . '|' . $email, $config['secret']), $key)) {
    http_response_code(400);
    echo str_replace('{ERRORES}', '<ul><li>El enlace de confirmación no es válido. Cópialo entero desde el correo.</li></ul>',
        file_get_contents(__DIR__ . '/privado/plantilla-regalo-error.html'));
    exit;
}
$fh = fopen($gift['csv'], 'a');
if ($fh) {
    flock($fh, LOCK_EX);
    fputcsv($fh, [date('Y-m-d H:i:s'), $email, $lista, '', 'confirmacion', 'confirmada'], ';');
    fclose($fh);
}
header('Location: /regalo/confirmada/', true, 303);
