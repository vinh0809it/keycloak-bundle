<?php

/**
 * Copyright (c) 2026 Vinh Vo. MIT License.
 */

declare(strict_types=1);

namespace Vinh0809it\KeycloakBundle\Test;

use Vinh0809it\KeycloakBundle\Client\KeycloakClient;
use Vinh0809it\KeycloakBundle\KeycloakBundle;
use Vinh0809it\KeycloakBundle\Security\LogoutTokenVerifier;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * A Keycloak realm as far as a resource server can tell, for the test suite: OIDC discovery and a
 * JWKS, so the firewall's real `oidc` handler verifies tokens this stub signs; the
 * client-credentials grant of the confidential clients registered with {@see serviceClient()}; and
 * whatever realm endpoints and grants the app or an SPI's test helper registers with {@see on()}
 * and {@see onGrant()}. Wire it as the `mock_response_factory` of the test environment's HTTP
 * clients, so the discovery client the token handler uses answers from here too.
 *
 * A subclass may keep the app's constants and helpers and answer its own grants in {@see grant()},
 * so the test files need not know the stub is shared.
 *
 * The signing key is generated once per cache dir and kept on disk, because the verifier caches
 * the discovered keys in the pool it was configured with: a fresh key per process would fail every
 * token minted after the first run. Generating one also drops the realm's entry from that pool.
 */
class KeycloakStub
{
    /** The prefix of each realm's key id, which ends with a hash of its issuer. */
    public const KEY_ID = 'stub';

    /** @var list<array<string, mixed>> every form body Keycloak received, with the request path as `_path` and the realm's issuer as `_issuer` */
    public static array $requests = [];

    /** @var array<string, JWK> issuer => its signing key: each realm signs with its own */
    private static array $keys = [];

    /**
     * Every token exchange asked of a {@see exchangeClient()}, granted or not, with the claims of the
     * subject token (empty when the realm did not sign it).
     *
     * @var list<array{client_id: string, audience: string, scope: ?string, subject: array<string, mixed>}>
     */
    public static array $exchanges = [];

    /** @var array<string, int> issuer => the status every request to it is answered with, while it is down */
    private static array $outages = [];

    /** @var array<string, array<string, mixed>> client id => the claims of its service account's token */
    private array $serviceClients = [];

    /** @var array<string, array{audiences: array<string, ?string>, claims: array<string, mixed>}> client id => what it may exchange for */
    private array $exchangeClients = [];

    /** @var list<array{string, string, callable(array<string, mixed>, array<string, mixed>): MockResponse}> method, path suffix, handler */
    private array $routes = [];

    /** @var list<callable(array<string, mixed>, self): ?MockResponse> */
    private array $grants = [];

    /**
     * @param CacheItemPoolInterface $discoveryCache the pool keycloak.discovery_cache names (cache.app by default)
     * @param list<string>           $firewalls      the firewalls whose handler discovers this realm, for the keys they cache
     */
    public function __construct(
        private readonly string $issuer,
        private readonly string $cacheDir,
        private readonly CacheItemPoolInterface $discoveryCache,
        private readonly array $firewalls = ['main'],
    ) {
    }

    public static function reset(): void
    {
        self::$requests = [];
        self::$exchanges = [];
        self::$outages = [];
    }

    /** Answers every request to this realm with $status and nothing else, until {@see recover()}. */
    final public function failWith(int $status = 503): void
    {
        self::$outages[$this->issuer()] = $status;
    }

    final public function recover(): void
    {
        unset(self::$outages[$this->issuer()]);
    }

    /** The realm's issuer, which is also the URL its endpoints answer under. */
    final public function issuer(): string
    {
        return rtrim($this->issuer, '/');
    }

    /**
     * A confidential client whose client-credentials grant answers with a token carrying $claims
     * (`sub`, `azp`, `aud`...). Any other client or grant on the token endpoint goes to {@see grant()}.
     *
     * @param array<string, mixed> $claims
     */
    final public function serviceClient(string $clientId, array $claims): void
    {
        $this->serviceClients[$clientId] = $claims;
    }

    /**
     * A confidential client allowed standard token exchange, as Keycloak applies the realm's rules:
     * the subject token must be one this realm signed and name the client in `aud`, and $audiences
     * maps each audience it may reach to the optional client scope that grants it, which the
     * request must carry, or to null for one of its default scopes. The answer keeps the subject's
     * `sub`, `sid` and `username`, with `aud` the audience alone, `azp` the client and $claims added
     * (the claims the client's own scopes would put in). Every request is recorded in
     * {@see $exchanges}. The client may be a {@see serviceClient()} too.
     *
     *     $realm->exchangeClient('my-api', ['other-api' => 'aud-other-api']);
     *
     * @param array<string, string|null> $audiences audience => its optional scope, or null
     * @param array<string, mixed>       $claims
     */
    final public function exchangeClient(string $clientId, array $audiences, array $claims = []): void
    {
        $this->exchangeClients[$clientId] = ['audiences' => $audiences, 'claims' => $claims];
    }

    /**
     * Answers $method requests whose path ends with $suffix, after the built-in endpoints.
     *
     * @param callable(array<string, mixed> $form, array<string, mixed> $options): MockResponse $handler
     */
    final public function on(string $method, string $suffix, callable $handler): void
    {
        $this->routes[] = [strtoupper($method), $suffix, $handler];
    }

    /**
     * Answers the token requests $handler recognises (an SPI authenticator's direct grant, say):
     * it returns null for one that is not its own, which goes on to the next handler, then to
     * {@see grant()}. Registered service clients are answered before any of them.
     *
     * @param callable(array<string, mixed> $form, self $realm): ?MockResponse $handler
     */
    final public function onGrant(callable $handler): void
    {
        $this->grants[] = $handler;
    }

    /**
     * @param array<string, mixed> $options
     */
    public function __invoke(string $method, string $url, array $options): MockResponse
    {
        $path = (string) parse_url($url, \PHP_URL_PATH);
        parse_str((string) ($options['body'] ?? ''), $parsed);
        /** @var array<string, mixed> $form */
        $form = $parsed;
        self::$requests[] = $form + ['_path' => $path, '_issuer' => $this->issuer()];
        if (isset(self::$outages[$this->issuer()])) {
            return new MockResponse('', ['http_code' => self::$outages[$this->issuer()]]);
        }

        if (str_ends_with($path, '/.well-known/openid-configuration')) {
            return self::json(['issuer' => $this->issuer(), 'jwks_uri' => $this->issuer().'/protocol/openid-connect/certs']);
        }
        if (str_ends_with($path, '/protocol/openid-connect/certs')) {
            return self::json(['keys' => [$this->key()->toPublic()->jsonSerialize()]]);
        }
        if (str_ends_with($path, '/protocol/openid-connect/token')) {
            return $this->token($form);
        }
        foreach ($this->routes as [$routeMethod, $suffix, $handler]) {
            if ($routeMethod === strtoupper($method) && str_ends_with($path, $suffix)) {
                return $handler($form, $options);
            }
        }

        return new MockResponse('', ['http_code' => 404]);
    }

    /**
     * Replaces the realm's signing key with a new one, as a key rotation at the realm does: the
     * verifier still holds the old key in its cache, and tokens signed from now on carry the new
     * key's id.
     */
    final public function rotateKey(): void
    {
        $key = self::$keys[$this->issuer()] = JWKFactory::createRSAKey(2048, ['alg' => 'RS256', 'use' => 'sig', 'kid' => self::KEY_ID.'-'.bin2hex(random_bytes(4))]);
        file_put_contents($this->keyFile(), json_encode($key->jsonSerialize()));
    }

    /**
     * A token the verifier accepts: $claims signed with the realm's key, `iss`, `iat` and `exp`
     * filled in when absent, and $header over the signature's own (`typ` => `at+jwt`, say).
     *
     * @param array<string, mixed>  $claims
     * @param array<string, string> $header
     */
    final public function sign(array $claims, array $header = []): string
    {
        $now = time();
        $payload = $claims + ['iss' => $this->issuer(), 'iat' => $now, 'exp' => $now + 300];

        $jws = (new JWSBuilder(new AlgorithmManager([new RS256()])))
            ->create()
            ->withPayload((string) json_encode($payload, \JSON_THROW_ON_ERROR))
            ->addSignature($this->key(), $header + ['alg' => 'RS256', 'kid' => $this->key()->get('kid')])
            ->build();

        return (new CompactSerializer())->serialize($jws);
    }

    /**
     * The `logout_token` the realm posts to a back-channel logout URL when session $sid of
     * $clientId ends, as Keycloak signs it; $claims overrides or adds to what it holds.
     *
     * @param array<string, mixed> $claims
     */
    final public function logoutToken(string $sid, string $clientId, ?string $sub = null, array $claims = []): string
    {
        return $this->sign($claims + array_filter([
            'aud' => $clientId,
            'sub' => $sub,
            'sid' => $sid,
            'typ' => 'Logout',
            'jti' => bin2hex(random_bytes(8)),
            'events' => [LogoutTokenVerifier::EVENT => new \stdClass()],
        ], static fn (mixed $value): bool => null !== $value), ['typ' => 'logout+jwt']);
    }

    /**
     * The token endpoint for every request that is not a registered service client's
     * client-credentials grant. Return null for a client or grant the app does not serve, which
     * Keycloak answers as an unauthorized client.
     *
     * @param array<string, mixed> $form
     */
    protected function grant(array $form): ?MockResponse
    {
        return null;
    }

    /**
     * @param array<string, mixed> $body
     */
    final protected static function json(array $body, int $status = 200): MockResponse
    {
        return new MockResponse((string) json_encode($body, \JSON_THROW_ON_ERROR), [
            'http_code' => $status,
            'response_headers' => ['content-type' => 'application/json'],
        ]);
    }

    private function keyFile(): string
    {
        return $this->cacheDir.'/keycloak-stub.'.md5($this->issuer()).'.key.json';
    }

    /**
     * @param array<string, mixed> $form
     */
    private function token(array $form): MockResponse
    {
        $clientId = (string) ($form['client_id'] ?? '');
        if (KeycloakClient::TOKEN_EXCHANGE === ($form['grant_type'] ?? null) && isset($this->exchangeClients[$clientId])) {
            return $this->exchange($clientId, $form);
        }
        $claims = $this->serviceClients[$clientId] ?? null;

        if (null !== $claims) {
            // A refused client-credentials grant is the caller's configuration — a wrong secret,
            // a client without a service account — and Keycloak answers it as such.
            if ('client_credentials' !== ($form['grant_type'] ?? null) || '' === (string) ($form['client_secret'] ?? '')) {
                return self::json(['error' => 'unauthorized_client'], 401);
            }

            return self::json(['access_token' => $this->sign($claims), 'token_type' => 'Bearer', 'expires_in' => 300]);
        }

        foreach ($this->grants as $handler) {
            $response = $handler($form, $this);
            if (null !== $response) {
                return $response;
            }
        }

        return $this->grant($form) ?? self::json(['error' => 'unauthorized_client'], 401);
    }

    /**
     * @param array<string, mixed> $form
     */
    private function exchange(string $clientId, array $form): MockResponse
    {
        $audience = (string) ($form['audience'] ?? '');
        $scope = '' !== (string) ($form['scope'] ?? '') ? (string) $form['scope'] : null;
        $subject = $this->claimsOf((string) ($form['subject_token'] ?? ''));
        self::$exchanges[] = ['client_id' => $clientId, 'audience' => $audience, 'scope' => $scope, 'subject' => $subject ?? []];

        if ('' === (string) ($form['client_secret'] ?? '')) {
            return self::json(['error' => 'unauthorized_client', 'error_description' => 'Invalid client or Invalid client credentials'], 401);
        }
        if (null === $subject || ($subject['exp'] ?? 0) <= time()) {
            return self::json(['error' => 'invalid_request', 'error_description' => 'Invalid token'], 400);
        }
        if (!\in_array($clientId, (array) ($subject['aud'] ?? []), true)) {
            return self::json(['error' => 'access_denied', 'error_description' => 'Client is not within the token audience'], 403);
        }
        $config = $this->exchangeClients[$clientId];
        if (!\array_key_exists($audience, $config['audiences'])
            || (null !== $config['audiences'][$audience] && !\in_array($config['audiences'][$audience], explode(' ', (string) $scope), true))) {
            return self::json(['error' => 'invalid_request', 'error_description' => 'Requested audience not available: '.$audience], 400);
        }

        return self::json([
            'access_token' => $this->sign(['aud' => [$audience], 'azp' => $clientId] + array_intersect_key($subject, array_flip(['sub', 'sid', 'username'])) + $config['claims']),
            'token_type' => 'Bearer',
            'expires_in' => 300,
            'issued_token_type' => KeycloakClient::ACCESS_TOKEN_TYPE,
        ]);
    }

    /**
     * The claims of a token this realm signed, or null for anything else.
     *
     * @return array<string, mixed>|null
     */
    private function claimsOf(string $token): ?array
    {
        try {
            $jws = (new CompactSerializer())->unserialize($token);
        } catch (\Throwable) {
            return null;
        }
        if (!(new JWSVerifier(new AlgorithmManager([new RS256()])))->verifyWithKey($jws, $this->key()->toPublic(), 0)) {
            return null;
        }
        $claims = json_decode((string) $jws->getPayload(), true);

        return \is_array($claims) && $this->issuer() === ($claims['iss'] ?? null) ? $claims : null;
    }

    private function key(): JWK
    {
        if (isset(self::$keys[$this->issuer()])) {
            return self::$keys[$this->issuer()];
        }

        $file = $this->keyFile();
        if (is_file($file)) {
            return self::$keys[$this->issuer()] = new JWK((array) json_decode((string) file_get_contents($file), true));
        }

        $key = self::$keys[$this->issuer()] = JWKFactory::createRSAKey(2048, ['alg' => 'RS256', 'use' => 'sig', 'kid' => self::KEY_ID.'-'.substr(md5($this->issuer()), 0, 8)]);
        @mkdir($this->cacheDir, 0o777, true);
        file_put_contents($file, json_encode($key->jsonSerialize()));
        foreach ($this->firewalls as $firewall) {
            // One realm caches its keys under the key itself; several, under its ".issuer_keysets".
            $this->discoveryCache->deleteItem(KeycloakBundle::discoveryCacheKey($firewall));
            $this->discoveryCache->deleteItem(KeycloakBundle::discoveryCacheKey($firewall).'.issuer_keysets');
        }

        return $key;
    }
}
