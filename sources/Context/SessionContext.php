<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Context;

final class SessionContext {
    public function __construct() {
    }

    public function get_context(string $data): string {
        return hash('sha384', $data);
    }

    /**
     * Devuelve el valor de una variable del servidor, o una cadena vacía si no existe.
     *
     * @param string $field El nombre de la variable del servidor.
     * @return string El valor de la variable del servidor, o una cadena vacía si no existe.
     */
    private function get_server_value(string $field): string {
        return $_SERVER[$field] ?? '';
    }
}
