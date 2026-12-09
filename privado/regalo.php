<?php
// Landing del QR de la charla HamburguesIA (17/12/2026): altas a la newsletter y al lanzamiento de Jano.
return [
    // Remitente de los emails de confirmación (buzón del dominio en Banahosting)
    'from'  => 'hola@jorgelaborda.es',
    // Dónde se guardan las altas (carpeta privada, no se sirve por web)
    'csv'   => __DIR__ . '/suscriptores.csv',
    // Listas: clave => [asunto del email de confirmación, frase del email]
    'sectores' => ['Hostelería', 'Alojamiento', 'Servicios', 'Comercio', 'Formación', 'Agencia', 'Otro'],
    'listas' => [
        'newsletter' => ['Confirma tu suscripción a la newsletter de Jorge Laborda',
                         'Gracias por apuntarte a mi newsletter. Solo falta que lo confirmes con este enlace:'],
        'jano'       => ['Confirma que quieres enterarte del lanzamiento de Jano',
                         'Gracias por apuntarte a la lista del lanzamiento de Jano. Solo falta que lo confirmes con este enlace:'],
    ],
];
