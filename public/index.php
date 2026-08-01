<?php

/**
 * DLUnire
 * Copyright (C) 2026 David E Luna M
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * @license AGPL-3.0-or-later
 */

use DLUnire\DLAuth\Auth\Auth;

session_start();

include dirname(__DIR__) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';

// TODO: esto se eliminará en cuanto se hayan terminado las pruebas:
final class Test extends Auth {
}

header('Content-Type: text/plain; charset=utf-8', true, 200);
$test = new Test();
$test->set_ip('127.0.0.1')->set_uri('/ciencia')
    ->create_session_user(
        field: 'session_data',
        data: [
            "username" => "dlunire",
            "email" => "info@dlunire.dev",
            "role" => "admin",
            "name" => "David Eduardo",
            "lastname" => "Luna Montilla",
            "alias" => "David E. Luna M.",
        ],
    );

print_r($test->get_session_data('session_data') ?? []);

print_r($_SERVER);
