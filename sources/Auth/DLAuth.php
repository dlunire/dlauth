<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Auth;

use DLUnire\DLAuth\Data\SessionData;
use DLUnire\DLAuth\Data\SessionsRemovalRequest;
use Override;
use TypeError;

/**
 * Implementación concreta base para el ecosistema DLUnire de {@see Auth}.
 *
 * Sigue siendo `abstract`: no está pensada para instanciarse
 * directamente, sino para que el consumidor final la extienda con su
 * propia clase concreta. `DLAuth` ya resuelve por completo la
 * orquestación común (mantener un snapshot legible de la sesión,
 * exponer {@see self::authenticated()}/{@see self::unauthenticated()}
 * como fachada ergonómica sobre ese snapshot, y encadenar
 * {@see self::delete_all_sessions()} con el TTL heredado de {@see Auth}),
 * dejando a la subclase final únicamente la responsabilidad de existir
 * como punto de instanciación con el nombre y el `namespace` que el
 * proyecto consumidor prefiera.
 *
 * A diferencia de un diseño anterior de esta clase, `DLAuth` no recibe
 * ningún mecanismo de persistencia inyectado por constructor (como un
 * hipotético `SessionRevocationStore`): la resolución de qué se elimina
 * y bajo qué condición se recibe exclusivamente como un `callable` en el
 * momento de invocar {@see self::delete_all_sessions()}, no como una
 * dependencia fija de toda la instancia. Esto mantiene a `DLAuth` —y por
 * extensión a `Auth`— completamente agnóstica de cualquier motor de
 * almacenamiento (SQL, SQLite, Redis, archivo, etc.); esa elección
 * corresponde enteramente al consumidor, en el propio callback que
 * inyecta en cada llamada.
 *
 * @package DLUnire\DLAuth\Auth
 * @author David E Luna M <info@dlunire.dev>
 * @copyright 2026 DLUnire
 * @license MIT
 */
abstract class DLAuth extends Auth {
    /**
     * Snapshot de los datos de la sesión, capturado en el constructor.
     *
     * Deliberadamente no se refresca tras {@see self::create_session_data()}
     * ni tras {@see self::delete_session_data()}/{@see self::logout()}.
     * Esto es seguro porque, por convención de enrutamiento del
     * ecosistema DLUnire, la creación de sesión ocurre exclusivamente en
     * peticiones `POST` (p. ej. `DLRoute::post('/login', [CreateSession::class, 'create'])`),
     * mientras que la lectura vía {@see self::authenticated()}/
     * {@see self::unauthenticated()} ocurre en peticiones `GET`/`HEAD` —
     * dos peticiones HTTP distintas, cada una con su propia instancia de
     * `DLAuth`. Creación y lectura nunca coinciden dentro del mismo
     * objeto, así que no existe el escenario de "crear y leer en la
     * misma petición" que exigiría refrescar este snapshot.
     *
     * Esta separación es también una decisión de seguridad, no solo de
     * ergonomía: mezclar creación y lectura de sesión en un mismo ciclo
     * de petición/respuesta abre la puerta a clases de vulnerabilidad
     * como session fixation. Forzar el patrón post-redirect-get (crear en
     * `POST`, leer en `GET`) es la mitigación estándar, y es
     * responsabilidad del enrutador (DLRoute), no de esta clase.
     *
     * @var SessionData
     */
    private SessionData $session_data;

    /**
     * Constructor de la clase DLAuth.
     *
     * Captura el snapshot inicial de {@see SessionData} inmediatamente
     * después de inicializar {@see Auth}, para que
     * {@see self::authenticated()}/{@see self::unauthenticated()} no
     * tengan que releer `$_SESSION` en cada invocación.
     *
     * @param string $field Nombre del campo de `$_SESSION` que esta
     * instancia va a gestionar (ver {@see Auth::$field}).
     */
    public function __construct(string $field) {
        parent::__construct(field: $field);
        $this->session_data = $this->get_session_data();
    }

    /**
     * Crea la sesión del usuario en el campo gestionado por esta
     * instancia.
     *
     * Implementación de {@see Auth::create_session_data()}. Antes de
     * delegar en {@see Auth::set_session_data()}, regenera el ID de
     * sesión de PHP mediante `session_regenerate_id(true)` — mitigación
     * estándar contra session fixation: si un atacante fijó o capturó el
     * ID de sesión del cliente antes de que este se autenticara, ese ID
     * queda invalidado en el momento exacto en que la autenticación
     * ocurre, y el atacante no puede heredar la sesión ya autenticada.
     *
     * La regeneración solo se ejecuta si la creación va a proceder de
     * verdad: primero se comprueba que no exista ya una sesión válida en
     * `$this->field` (el mismo guard "write-once" que aplica
     * {@see Auth::set_session_data()}). Si ya existía una sesión válida,
     * el método retorna `false` sin regenerar el ID ni tocar `$_SESSION`
     * — regenerar el ID en ese caso dejaría al cliente con un ID nuevo
     * sin que se haya creado ningún dato nuevo, un estado confuso e
     * innecesario.
     *
     * Requiere que `session_start()` ya se haya invocado en algún punto
     * anterior de la petición (responsabilidad del consumidor, típicamente
     * en el punto de entrada de la aplicación); de lo contrario lanza
     * `RuntimeException` en vez de dejar que PHP emita un warning
     * silencioso.
     *
     * @param array $data Los datos adicionales a almacenar en la sesión.
     * @return bool `true` si la sesión se creó correctamente; `false` si
     * ya existía una sesión válida en este campo.
     * @throws \RuntimeException Si no hay una sesión de PHP activa
     * (`session_start()` no fue invocado previamente).
     */
    #[Override]
    public function create_session_data(array $data): bool {
        if (\session_status() !== \PHP_SESSION_ACTIVE) {
            throw new \RuntimeException(
                'No hay una sesión activa. Debe invocarse «session_start()» antes de crear datos de sesión.'
            );
        }

        if ($this->session_data->is_valid_session) {
            return false;
        }

        \session_regenerate_id(true);

        return $this->set_session_data(data: $data);
    }

    /**
     * Implementación de {@see Auth::delete_all_sessions()}.
     *
     * El flujo es estrictamente secuencial y cada paso puede detener el
     * resto:
     *
     * 1. Invoca {@see Auth::mark_revalidated()}. Si la sesión todavía
     *    está dentro del rango del TTL (o no hay sesión válida), el
     *    callback `$fn` **no se invoca en absoluto** — este es el punto
     *    donde se evita el costo de que el consumidor consulte su fuente
     *    externa (p. ej. una base de datos) en cada petición.
     * 2. Si correspondía revalidar, invoca `$fn()` y exige que el
     *    resultado sea una instancia de {@see SessionsRemovalRequest};
     *    de lo contrario lanza `TypeError` de inmediato, en vez de fallar
     *    de forma ambigua más adelante.
     * 3. Consulta {@see SessionsRemovalRequest::is_removable()}. Solo si
     *    es `true` se invoca {@see Auth::delete_session_data()}; en caso
     *    contrario, el método termina sin eliminar nada.
     *
     * @param callable $fn Debe devolver una instancia de
     * {@see SessionsRemovalRequest} ya configurada por el consumidor
     * (típicamente construida a partir del resultado de su propia
     * consulta a una fuente externa).
     * @return self
     * @throws TypeError Si `$fn()` no devuelve una instancia de
     * {@see SessionsRemovalRequest}.
     */
    #[Override]
    public function delete_all_sessions(callable $fn): self {
        $is_updatetable = $this->mark_revalidated();

        if (!$is_updatetable) {
            return $this;
        }

        /** @var SessionsRemovalRequest $removal_session */
        $removal_session = $fn();

        if (!($removal_session instanceof SessionsRemovalRequest)) {
            throw new TypeError("Se esperaba como valor de retorno una instancia de «SessionsRemovalRequest».");
        }

        if (!$removal_session->is_removable()) return $this;
        $this->delete_session_data();

        return $this;
    }

    /**
     * Ejecuta `$fn` únicamente si existe una sesión válida, pasándole el
     * snapshot de {@see SessionData} capturado en el constructor.
     *
     * Evita que el consumidor tenga que comprobar
     * `is_valid_session` por su cuenta antes de usar los datos de la
     * sesión — encapsula esa comprobación en un único punto de entrada.
     *
     * @param callable $fn Callback que recibe el `SessionData` vigente.
     * Solo se invoca si la sesión es válida.
     * @return void
     */
    public function authenticated(callable $fn): void {
        if (!$this->session_data->is_valid_session) return;
        $fn($this->session_data);
    }

    /**
     * Ejecuta `$fn` únicamente si **no** existe una sesión válida.
     *
     * Complemento simétrico de {@see self::authenticated()}, útil para
     * flujos tipo "si no hay sesión, redirigir a login" sin que el
     * consumidor tenga que negar la comprobación por su cuenta.
     *
     * @param callable $fn Callback que recibe el `SessionData` (inválido)
     * vigente. Solo se invoca si no hay sesión válida.
     * @return void
     */
    public function unauthenticated(callable $fn): void {
        if ($this->session_data->is_valid_session) return;
        $fn($this->session_data);
    }

    /**
     * Cierra la sesión local (este dispositivo únicamente).
     *
     * Fachada pública sobre {@see Auth::delete_session_data()}, expuesta
     * bajo un nombre más reconocible para el consumidor final. Para
     * cerrar sesión en todos los dispositivos, ver
     * {@see self::delete_all_sessions()}.
     *
     * @return bool `true` si existía una sesión válida y se eliminó;
     * `false` si no había ninguna sesión que cerrar.
     */
    public function logout(): bool {
        return $this->delete_session_data();
    }

    /**
     * Verifica que un hash recibido coincida con el `token` almacenado en
     * la sesión actual.
     *
     * `DLAuth` nunca lee la petición HTTP por sí misma: `$received_hash`
     * debe llegar ya resuelto desde afuera (típicamente extraído por
     * DLRoute a partir de un header, cookie o parámetro de la petición),
     * de la misma forma en que {@see self::delete_all_sessions()} recibe
     * el resultado de una consulta externa en vez de ejecutarla. Este
     * método se limita a comparar ese valor contra el estado de sesión
     * ya cargado en {@see self::$session_data}.
     *
     * La comparación usa {@see \hash_equals()} en lugar del operador
     * `===`. Es una decisión de seguridad, no de estilo: comparar dos
     * strings con `===` en PHP puede filtrar información sobre cuántos
     * caracteres iniciales coinciden a través del tiempo que tarda la
     * comparación (timing attack), porque `===` deja de comparar en
     * cuanto encuentra la primera diferencia. `hash_equals()` compara en
     * tiempo constante independientemente de en qué posición difieran
     * los strings, eliminando esa fuga de información — imprescindible
     * en cualquier comparación de tokens, hashes o firmas frente a un
     * valor que puede provenir de un cliente no confiable.
     *
     * @param string $received_hash Hash recibido desde la petición
     * actual, ya extraído por la capa de enrutamiento.
     * @return bool `true` si existe una sesión válida y `$received_hash`
     * coincide exactamente con {@see \DLUnire\DLAuth\Data\SessionData::$token};
     * `false` en cualquier otro caso, incluyendo la ausencia de sesión
     * válida.
     */
    public function verify_token(string $received_hash): bool {
        if (!$this->session_data->is_valid_session) {
            return false;
        }

        return \hash_equals($this->session_data->token, $received_hash);
    }
}
