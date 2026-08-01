<?php

declare(strict_types=1);

namespace DLUnire\DLAuth;

abstract class Auth {
    public function __construct() {
    }

    /**
     * Crea una variable de sesión a partir de la información del token. La información
     * del token es el resultado de la autenticación o confirmación de la cuenta.
     *
     * @param string $token El token de autenticación.
     * @return bool True si la sesión se creó correctamente, false en caso contrario.
     */
    public function create_user(string $token): bool {
        return false;
    }
}
