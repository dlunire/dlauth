<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Auth;

/**
 * Define el contrato para los motores de almacenamiento responsables
 * de la persistencia y revocación global de sesiones en el ecosistema DLUnire.
 *
 * @package DLUnire\DLAuth\Auth
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
interface SessionRevocationStore {
    /**
     * Invalida todas las sesiones activas asociadas a un identificador de usuario.
     *
     * Esta acción debe reflejarse en la fuente autoritativa (base de datos,
     * caché centralizada, etc.) para que cualquier dispositivo que evalúe
     * el TTL de su sesión local sea rechazado en su próxima validación.
     *
     * @param string|int $user_id El identificador único del usuario.
     * @return void
     */
    public function invalidate_all(string|int $user_id): void;
}
