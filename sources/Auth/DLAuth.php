<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Auth;

use Override;

/**
 * Implementación concreta y por defecto de {@see Auth} para el
 * ecosistema DLUnire.
 *
 * Delega la persistencia de revocación global en una implementación
 * inyectada de {@see SessionRevocationStore}, manteniendo esta clase
 * agnóstica del motor de almacenamiento subyacente (SQL, SQLite, Redis,
 * archivo, etc.) — esa elección corresponde al consumidor del framework
 * al construir la instancia de `DLAuth`.
 *
 * @package DLUnire\DLAuth\Auth
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
final class DLAuth extends Auth {
    /**
     * @param SessionRevocationStore $revocation_store Implementación
     * concreta responsable de persistir y consultar el estado de
     * revocación global de sesiones.
     */
    public function __construct(
        private readonly SessionRevocationStore $revocation_store,
    ) {
        parent::__construct();
    }

    /**
     * {@inheritDoc}
     *
     * Delega directamente en {@see SessionRevocationStore::invalidate_all()}.
     */
    #[Override]
    protected function revoke_all_sessions(string|int $user_id): void {
        $this->revocation_store->invalidate_all($user_id);
    }
}
