<?php

declare(strict_types=1);

namespace DLUnire\DLAuth\Context;

use DLUnire\DLAuth\Enums\SameSite;

/**
 * Representa una cookie HTTP y encapsula su construcción mediante una interfaz fluida (fluent interface).
 *
 * Esta clase separa la **identidad** de la cookie (nombre y valor, inmutables tras la
 * construcción) de sus **atributos de entrega** (expiración, ruta, dominio, flags de
 * seguridad), que sí pueden configurarse de forma incremental antes de enviarla al
 * cliente mediante {@see self::dispatch()}.
 *
 * El nombre y el valor se marcan como `readonly` porque identifican unívocamente la
 * cookie: alterarlos después de instanciada rompería la trazabilidad de qué cookie se
 * está configurando. Los atributos de entrega, en cambio, se modelan como mutables
 * internamente pero se exponen solo a través de setters encadenables (`self`), lo que
 * permite una sintaxis de configuración declarativa sin sacrificar el encapsulamiento:
 *
 * ```php
 * (new Cookie('session_id', $token))
 *     ->set_path('/')
 *     ->set_secure(true)
 *     ->set_http_only(true)
 *     ->set_same_site(SameSite::STRICT)
 *     ->set_expires(time() + 3600)
 *     ->dispatch();
 * ```
 *
 * Además de la API de instancia, expone un pequeño conjunto de operaciones
 * estáticas ({@see self::has()}, {@see self::get()}, {@see self::remove()})
 * para las consultas y bajas de cookies que no requieren construir un objeto
 * completo, ya que operan directamente sobre `$_COOKIE` o sobre una
 * eliminación inmediata.
 *
 * @package DLUnire\DLAuth\Context
 *
 * @final Esta clase no está pensada para extenderse. El comportamiento de una cookie
 * HTTP está delimitado por la especificación (RFC 6265) y no por variaciones de
 * subclase; introducir herencia aquí añadiría superficie de mutación sin beneficio
 * semántico.
 */
final class Cookie {
    /**
     * Nombre de la cookie HTTP.
     *
     * Es `readonly` porque el nombre define la identidad de la cookie: una vez
     * construida la instancia, no tiene sentido de dominio "renombrarla" sin crear
     * una cookie distinta.
     *
     * @var non-empty-string $cookie_name
     */
    private readonly string $cookie_name;

    /**
     * Valor almacenado en la cookie HTTP.
     *
     * Al igual que el nombre, se fija en el constructor. Si el valor necesita
     * cambiar, se debe instanciar una nueva `Cookie`, evitando así estados
     * intermedios inconsistentes entre nombre y valor.
     *
     * @var non-empty-string $cookie_value
     */
    private readonly string $cookie_value;

    /**
     * Marca de tiempo (timestamp UNIX) en la que expira la cookie.
     *
     * Un valor de `0` (por defecto) instruye al navegador a tratarla como cookie
     * de sesión, es decir, que expira al cerrar el navegador.
     *
     * @var int $cookie_expires
     */
    private int $cookie_expires = 0;

    /**
     * Ruta bajo la cual la cookie es válida.
     *
     * Por defecto es `/`, de forma que la cookie esté disponible en todo el
     * dominio salvo que se restrinja explícitamente.
     *
     * @var string $path
     */
    private string $path = "/";

    /**
     * Dominio para el cual la cookie es válida.
     *
     * `null` deja que el navegador determine el dominio a partir del host actual,
     * que es el comportamiento más seguro por defecto (evita fugas accidentales
     * a subdominios no previstos).
     *
     * @var non-empty-string|null $domain
     */
    private ?string $domain = null;

    /**
     * Indica si la cookie solo debe transmitirse sobre conexiones HTTPS.
     *
     * El valor por defecto es `false` de forma deliberada: esta clase no tiene
     * visibilidad propia del esquema (HTTP/HTTPS) de la petición actual, y
     * asumir `true` incondicionalmente rompería flujos legítimos en HTTP plano
     * (p. ej. desarrollo local sin TLS). La determinación real del esquema le
     * corresponde al enrutador (DLRoute), que ya resuelve este dato de forma
     * confiable a partir de la configuración de entorno en lugar de confiar en
     * headers inyectables por el cliente (p. ej. `X-Forwarded-Proto`) — véase
     * el análisis de detección de esquema HTTPS detrás de proxy inverso en
     * DLRoute. Se espera que el consumidor de `Cookie` (típicamente un
     * middleware o servicio de `DLAuth` integrado con DLRoute) invoque
     * {@see self::set_secure()} con el resultado de esa detección antes de
     * llamar a {@see self::dispatch()}, en lugar de dejar este valor en su
     * default.
     *
     * @var bool $secure
     */
    private bool $secure = false;

    /**
     * Indica si la cookie es inaccesible desde JavaScript del lado del cliente
     * (`document.cookie`), mitigando ataques de robo de sesión vía XSS.
     *
     * @var bool $http_only
     */
    private bool $http_only = true;

    /**
     * Valor del atributo `SameSite`, que controla el envío de la cookie en
     * peticiones de origen cruzado (cross-site).
     *
     * Se modela como un enum tipado ({@see SameSite}) en lugar de un `string`
     * arbitrario para eliminar en tiempo de compilación valores inválidos
     * (p. ej. `"stric"` mal escrito), algo que el propio navegador no valida.
     *
     * El valor por defecto es {@see SameSite::LAX} porque es el comportamiento
     * que Chrome y Firefox aplican de forma nativa cuando el atributo
     * `SameSite` está ausente del header `Set-Cookie`. De esta forma, no
     * configurar explícitamente esta propiedad produce el mismo resultado que
     * no enviar el atributo en absoluto, sin necesidad de un valor centinela
     * ni de lógica condicional en {@see self::dispatch()}.
     *
     * @var SameSite $same_site
     */
    private SameSite $same_site = SameSite::LAX;

    /**
     * @param non-empty-string $cookie_name Nombre de la cookie.
     * @param non-empty-string $cookie_value Valor de la cookie.
     */
    public function __construct(string $cookie_name, string $cookie_value) {
        $this->cookie_name = $cookie_name;
        $this->cookie_value = $cookie_value;
    }

    /**
     * Establece la política `SameSite` de la cookie.
     *
     * @param SameSite $same_site
     * @return self Permite encadenar llamadas (fluent interface).
     */
    public function set_same_site(SameSite $same_site): self {
        $this->same_site = $same_site;
        return $this;
    }

    /**
     * Establece la ruta bajo la cual la cookie será válida.
     *
     * @param string $path
     * @return self
     */
    public function set_path(string $path): self {
        $this->path = $path;
        return $this;
    }

    /**
     * Establece el dominio para el cual la cookie será válida.
     *
     * @param non-empty-string|null $domain `null` para que el navegador infiera
     * el dominio a partir del host actual.
     * @return self
     */
    public function set_domain(?string $domain): self {
        $this->domain = $domain;
        return $this;
    }

    /**
     * Determina si la cookie debe enviarse únicamente sobre HTTPS.
     *
     * @param bool $secure
     * @return self
     */
    public function set_secure(bool $secure): self {
        $this->secure = $secure;
        return $this;
    }

    /**
     * Determina si la cookie es inaccesible desde JavaScript del cliente.
     *
     * @param bool $http_only
     * @return self
     */
    public function set_http_only(bool $http_only): self {
        $this->http_only = $http_only;
        return $this;
    }

    /**
     * Establece el timestamp UNIX de expiración de la cookie.
     *
     * @param int $expires Timestamp UNIX. Un valor de `0` la convierte en
     * cookie de sesión.
     * @return self
     */
    public function set_expires(int $expires): self {
        $this->cookie_expires = $expires;
        return $this;
    }

    /**
     * Despacha la cookie al cliente HTTP mediante `setcookie()`, aplicando todos
     * los atributos configurados previamente a través de la interfaz fluida.
     *
     * @return bool
     */
    public function dispatch(): bool {
        return setcookie(
            name: $this->cookie_name,
            value: $this->cookie_value,
            options: [
                'expires' => $this->cookie_expires,
                'path' => $this->path,
                'domain' => $this->domain,
                'secure' => $this->secure,
                'httponly' => $this->http_only,
                'samesite' => $this->same_site->value,
            ]
        );
    }

    /**
     * Determina si una cookie con el nombre dado existe en la petición HTTP
     * actual.
     *
     * Esta comprobación opera exclusivamente sobre `$_COOKIE`, es decir,
     * sobre cookies que el cliente ya envió en esta petición. No refleja
     * cookies que se hayan configurado con {@see self::dispatch()} durante
     * el ciclo de vida actual, ya que el navegador no las hace visibles
     * hasta la siguiente petición.
     *
     * @param string $cookie_name Nombre de la cookie a comprobar.
     * @return bool `true` si la cookie está presente en la petición actual.
     */
    public static function has(string $cookie_name): bool {
        return isset($_COOKIE[$cookie_name]);
    }

    /**
     * Obtiene el valor crudo de una cookie enviada en la petición HTTP
     * actual.
     *
     * Al igual que {@see self::has()}, lee directamente de `$_COOKIE` y por
     * tanto no ve cookies despachadas en la petición actual vía
     * {@see self::dispatch()}, sino solo las que el cliente ya poseía al
     * momento de la petición.
     *
     * Nota de seguridad: este método devuelve el valor **sin validar ni
     * sanear**. El valor proviene de `$_COOKIE`, que es entrada controlada
     * por el cliente y, por tanto, no confiable. El código que consuma este
     * valor es responsable de validarlo (p. ej. verificar una firma HMAC o
     * un token de sesión) antes de tratarlo como dato confiable.
     *
     * @param string $cookie_name Nombre de la cookie a obtener.
     * @return non-empty-string|null Valor de la cookie, o `null` si no existe.
     */
    public static function get(string $cookie_name): ?string {
        return $_COOKIE[$cookie_name] ?? null;
    }

    /**
     * Elimina una cookie del cliente, instruyendo al navegador a expirarla
     * inmediatamente mediante una fecha de expiración en el pasado.
     *
     * Nota de diseño importante: para que el navegador reconozca esta
     * llamada como una actualización de la *misma* cookie (y no la creación
     * de una cookie distinta que coexiste con la original), `$path` y
     * `$domain` deben coincidir exactamente con los valores usados al
     * establecerla originalmente vía {@see self::dispatch()}. Por ello este
     * método acepta ambos parámetros en lugar de asumir siempre los
     * defaults (`'/'` y `null`) — si la cookie original se configuró con un
     * `path` o `domain` distintos, deben pasarse aquí los mismos valores
     * exactos, o la cookie original no se eliminará y ambas coexistirán
     * como entidades independientes en el cliente.
     *
     * @param string $cookie_name Nombre de la cookie a eliminar.
     * @param string $path Debe coincidir con el `path` usado al establecer
     * la cookie originalmente. Por defecto `'/'`, igual que
     * {@see self::$path}.
     * @param non-empty-string|null $domain Debe coincidir con el `domain`
     * usado al establecer la cookie originalmente. Por defecto `null`,
     * igual que {@see self::$domain}.
     * @return void
     */
    public static function remove(string $cookie_name, string $path = '/', ?string $domain = null): void {
        setcookie($cookie_name, '', [
            'expires' => time() - 3600,
            'path' => $path,
            'domain' => $domain,
        ]);
    }
}
