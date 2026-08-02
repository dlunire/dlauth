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

use DLUnire\DLAuth\Auth\DLAuth as Test;

session_start();

include dirname(__DIR__) . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';

header('Content-Type: text/plain; charset=utf-8', true, 200);

final class Testing extends Test {
    public function __construct(string $field) {
        parent::__construct(field: $field);
    }
}

$test = new Testing('__DLUNIRE__');

$test->set_ip('127.0.0.1')->set_uri('/ciencia')
    ->set_two_factor_token(bin2hex(random_bytes(30)))
    ->set_revalidation_ttl(30)
    ->create_session_data([
        "username" => "dlunire",
        "email" => "info@dlunire.dev",
        "role" => "admin",
        "name" => "David Eduardo",
        "lastname" => "Luna Montilla",
        "alias" => "David E. Luna M.",
    ]);

print_r($test->get_session_data() ?? []);

// print_r($_SERVER);
