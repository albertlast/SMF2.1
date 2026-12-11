<?php

/**
 * Simple Machines Forum (SMF)
 *
 * @package SMF
 * @author Simple Machines https://www.simplemachines.org
 * @copyright 2026 Simple Machines and individual contributors
 * @license https://www.simplemachines.org/about/smf/license.php BSD
 *
 * @version 3.0 Alpha 4
 */

declare(strict_types=1);

namespace SMF\Authentication;

use SMF\IP;
use SMF\Url;
use SMF\Utils;

/**
 * Speaks OpenID Connect to one identity provider.
 *
 * Authorization code flow with PKCE, which is what every provider supports and
 * the only one appropriate for a server that can keep a secret.
 *
 * On not checking the ID token signature: the token is read from the response
 * to our own back channel POST to the token endpoint, made over TLS with the
 * certificate verified and the client authenticated. OpenID Connect Core
 * section 3.1.3.7 item 6 allows skipping signature validation in exactly that
 * case, which is why the certificate check in fetch() is not optional and why
 * the token is never read from the redirect. Take either of those away and the
 * signature
 * would have to be checked, which would mean JWKS handling and a hard
 * dependency on openssl that SMF does not currently have.
 */
class OidcClient
{
	/*******************
	 * Public properties
	 *******************/

	/**
	 * @var string
	 *
	 * Why the last call failed, for the error log.
	 */
	public string $error = '';

	/*********************
	 * Internal properties
	 *********************/

	/**
	 * @var \SMF\Authentication\Provider
	 *
	 * The provider we are talking to.
	 */
	protected Provider $provider;

	/****************
	 * Public methods
	 ****************/

	/**
	 * Constructor.
	 *
	 * @param \SMF\Authentication\Provider $provider The provider to talk to.
	 */
	public function __construct(Provider $provider)
	{
		$this->provider = $provider;
	}

	/**
	 * Fetches, and caches, the provider's discovery document.
	 *
	 * @param bool $force Whether to refetch even if we have one.
	 * @return array The document, or an empty array if it could not be had.
	 */
	public function discover(bool $force = false): array
	{
		$cached = $this->provider->settings['discovery'] ?? [];

		// A day is long enough to notice a provider moving an endpoint, and
		// short enough not to hammer them on every login.
		if (
			!$force
			&& $cached !== []
			&& ($this->provider->settings['discovered_at'] ?? 0) > time() - 86400
		) {
			return $cached;
		}

		$url = rtrim($this->provider->issuer, '/') . '/.well-known/openid-configuration';
		$body = $this->fetch($url);

		if ($body === null) {
			// Stale endpoints beat no endpoints if the provider is briefly down.
			return $cached;
		}

		$document = Utils::jsonDecode($body, true);

		if (!\is_array($document) || empty($document['authorization_endpoint']) || empty($document['token_endpoint'])) {
			$this->error = 'discovery document from ' . $url . ' is missing its endpoints';

			return $cached;
		}

		// The issuer has to agree with where we looked, or we are being told
		// about somebody else's endpoints.
		if (($document['issuer'] ?? null) !== $this->provider->issuer) {
			$this->error = 'discovery issuer ' . ($document['issuer'] ?? '(none)') . ' does not match ' . $this->provider->issuer;

			return $cached;
		}

		$this->provider->settings['discovery'] = $document;
		$this->provider->settings['discovered_at'] = time();
		$this->provider->save();

		return $document;
	}

	/**
	 * Builds the URL to send the member to, and the state to remember.
	 *
	 * @param string $return_to Where to put them once they are back.
	 * @param bool $force_login Whether the provider must challenge them again
	 *    rather than answering out of a session it already has.
	 * @return ?array The 'url' to send them to and the 'state' to stash in the
	 *    session, or null if we could not work out where to send them.
	 */
	public function beginAuthorization(string $return_to = '', bool $force_login = false): ?array
	{
		$document = $this->discover();

		if (($document['issuer'] ?? null) !== $this->provider->issuer || !self::isHttpsEndpoint($document['authorization_endpoint'] ?? null) || !self::isHttpsEndpoint($this->provider->redirectUri())) {
			return null;
		}

		// The verifier never leaves this server; only its hash goes out, so an
		// intercepted authorization code cannot be redeemed by anyone else.
		$verifier = self::base64UrlEncode(random_bytes(32));

		$state = [
			'provider' => $this->provider->id,
			'state' => bin2hex(random_bytes(16)),
			'nonce' => bin2hex(random_bytes(16)),
			'verifier' => $verifier,
			'return_to' => $return_to,
			'created' => time(),
			'force_login' => $force_login,
			'issuer' => $this->provider->issuer,
			'client_id' => $this->provider->client_id,
		];

		$query = [
			'response_type' => 'code',
			'client_id' => $this->provider->client_id,
			'redirect_uri' => $this->provider->redirectUri(),
			'scope' => $this->provider->scopes,
			'state' => $state['state'],
			'nonce' => $state['nonce'],
			'code_challenge' => self::base64UrlEncode(hash('sha256', $verifier, true)),
			'code_challenge_method' => 'S256',
		];

		/*
		 * Asking somebody to prove who they are is worthless if the provider
		 * answers out of the session it already has: they would prove only that
		 * they signed in there at some point, which we knew. This is the request
		 * that says "challenge them again, now" (OIDC Core 3.1.2.1).
		 */
		if ($force_login) {
			$query['prompt'] = 'login';
			$query['max_age'] = 0;
		}

		return [
			'url' => $document['authorization_endpoint']
				. (str_contains($document['authorization_endpoint'], '?') ? '&' : '?')
				. http_build_query($query, '', '&'),
			'state' => $state,
		];
	}

	/**
	 * Trades the authorization code for tokens, and returns the claims.
	 *
	 * @param string $code The code the provider sent back.
	 * @param array $state What beginAuthorization() stashed in the session.
	 * @return ?array The claims about the member, or null if anything is off.
	 */
	public function completeAuthorization(string $code, array $state): ?array
	{
		$document = $this->discover();

		if (
			($document['issuer'] ?? null) !== $this->provider->issuer
			|| ($state['issuer'] ?? null) !== $this->provider->issuer
			|| ($state['client_id'] ?? null) !== $this->provider->client_id
			|| !self::isHttpsEndpoint($document['token_endpoint'] ?? null)
			|| !self::isHttpsEndpoint($this->provider->redirectUri())
		) {
			$this->error = 'invalid token endpoint or provider configuration changed';

			return null;
		}

		$data = [
			'grant_type' => 'authorization_code',
			'code' => $code,
			'redirect_uri' => $this->provider->redirectUri(),
			'code_verifier' => $state['verifier'] ?? '',
		];
		$headers = [];

		// OAuth 2.0 requires a single client authentication method per request.
		$methods = $document['token_endpoint_auth_methods_supported'] ?? ['client_secret_basic'];

		if (!\is_array($methods)) {
			$this->error = 'invalid token endpoint authentication metadata';

			return null;
		}

		if (\in_array('client_secret_basic', $methods, true)) {
			$headers[] = 'Authorization: Basic ' . base64_encode(
				urlencode($this->provider->client_id) . ':' . urlencode($this->provider->client_secret),
			);
		} elseif (\in_array('client_secret_post', $methods, true)) {
			$data['client_id'] = $this->provider->client_id;
			$data['client_secret'] = $this->provider->client_secret;
		} else {
			$this->error = 'no supported token endpoint authentication method';

			return null;
		}

		$body = $this->fetch($document['token_endpoint'], $data, $headers);

		if ($body === null) {
			return null;
		}

		$token = Utils::jsonDecode($body, true);

		if (!\is_array($token) || !\is_string($token['id_token'] ?? null) || $token['id_token'] === '') {
			$this->error = 'token endpoint returned no id_token';

			return null;
		}

		$claims = self::decodeIdToken($token['id_token']);

		if ($claims === null) {
			$this->error = 'could not read the id_token';

			return null;
		}

		if (!$this->claimsAreAcceptable($claims, $state)) {
			return null;
		}

		// Ask for the rest only if the token did not carry it. Some providers
		// keep the ID token small and put the profile behind userinfo.
		if (empty($claims['email']) && !empty($document['userinfo_endpoint']) && !empty($token['access_token'])) {
			$body = $this->fetch(
				$document['userinfo_endpoint'],
				null,
				['Authorization: Bearer ' . $token['access_token']],
			);

			$userinfo = $body === null ? null : Utils::jsonDecode($body, true);

			// The sub has to be the same person we just authenticated.
			if (\is_array($userinfo) && ($userinfo['sub'] ?? '') === $claims['sub']) {
				$claims += array_intersect_key($userinfo, array_flip(['email', 'email_verified', 'name', 'preferred_username']));
			}
		}

		// A verified email must be represented by the JSON boolean true.
		$claims['email_verified'] = ($claims['email_verified'] ?? false) === true;

		return $claims;
	}

	/***********************
	 * Public static methods
	 ***********************/

	/**
	 * Base64url, as the JOSE specifications use it.
	 *
	 * @param string $data Raw bytes.
	 * @return string The encoded form.
	 */
	public static function base64UrlEncode(string $data): string
	{
		return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
	}

	/**
	 * The reverse of self::base64UrlEncode().
	 *
	 * @param string $data The encoded form.
	 * @return string Raw bytes.
	 */
	public static function base64UrlDecode(string $data): string
	{
		return (string) base64_decode(strtr($data, '-_', '+/') . str_repeat('=', (4 - \strlen($data) % 4) % 4), true);
	}

	/**
	 * Reads the claims out of an ID token without checking its signature.
	 *
	 * Only safe because of where the caller got the token; see the note on this
	 * class. Do not call this with a token that arrived any other way.
	 *
	 * @param string $id_token The JWT.
	 * @return ?array The payload, or null if it is not a readable JWT.
	 */
	public static function decodeIdToken(string $id_token): ?array
	{
		$parts = explode('.', $id_token);

		if (\count($parts) !== 3) {
			return null;
		}

		foreach ($parts as $part) {
			if (!preg_match('~^[A-Za-z0-9_-]+$~D', $part) || self::base64UrlEncode(self::base64UrlDecode($part)) !== $part) {
				return null;
			}
		}

		$header = json_decode(self::base64UrlDecode($parts[0]), true);
		$claims = json_decode(self::base64UrlDecode($parts[1]), true);

		// SMF does not negotiate unsigned ID tokens. This is a format check,
		// not signature verification; the token still relies on verified TLS.
		if (!\is_array($header) || !\is_string($header['alg'] ?? null) || $header['alg'] === '' || $header['alg'] === 'none' || isset($header['crit'])) {
			return null;
		}

		return \is_array($claims) && \is_string($claims['sub'] ?? null) && $claims['sub'] !== '' ? $claims : null;
	}

	/******************
	 * Internal methods
	 ******************/

	/**
	 * Checks the claims are about us, from who we asked, and still current.
	 *
	 * @param array $claims The decoded ID token payload.
	 * @param array $state What we stashed before sending the member away.
	 * @return bool Whether the claims can be trusted.
	 */
	protected function claimsAreAcceptable(array $claims, array $state): bool
	{
		$now = time();
		$skew = 60;

		if (($claims['iss'] ?? null) !== $this->provider->issuer) {
			$this->error = 'id_token issuer does not match the configured issuer';

			return false;
		}

		if (!\is_string($claims['sub'] ?? null) || $claims['sub'] === '' || \strlen($claims['sub']) > 255) {
			$this->error = 'id_token subject is invalid';

			return false;
		}

		$audience = $claims['aud'] ?? null;
		$audience = \is_string($audience) ? [$audience] : $audience;

		if (!\is_array($audience) || !array_is_list($audience) || !\in_array($this->provider->client_id, $audience, true)) {
			$this->error = 'id_token was not issued for this client';

			return false;
		}

		foreach ($audience as $entry) {
			if (!\is_string($entry) || $entry === '') {
				$this->error = 'id_token audience is invalid';

				return false;
			}
		}

		if ((\count($audience) > 1 || array_key_exists('azp', $claims)) && ($claims['azp'] ?? null) !== $this->provider->client_id) {
			$this->error = 'id_token authorized party is missing or does not match this client';

			return false;
		}

		if (!\is_int($claims['exp'] ?? null) || $claims['exp'] <= $now - $skew) {
			$this->error = 'id_token expiration is invalid or expired';

			return false;
		}

		if (!\is_int($claims['iat'] ?? null) || $claims['iat'] <= 0 || $claims['iat'] > $now + $skew || $claims['iat'] >= $claims['exp']) {
			$this->error = 'id_token issue time is invalid';

			return false;
		}

		if (array_key_exists('nbf', $claims) && (!\is_int($claims['nbf']) || $claims['nbf'] > $now + $skew)) {
			$this->error = 'id_token is not yet valid';

			return false;
		}

		if (!\is_string($state['nonce'] ?? null) || $state['nonce'] === '' || !\is_string($claims['nonce'] ?? null) || !hash_equals($state['nonce'], $claims['nonce'])) {
			$this->error = 'id_token nonce does not match the one we sent';

			return false;
		}

		// max_age=0 requires fresh authentication, not just a newly issued token.
		if (!empty($state['force_login']) || !empty($state['reauth_for'])) {
			$auth_time = $claims['auth_time'] ?? null;
			$created = $state['created'] ?? null;

			if (
				!\is_int($auth_time) || !\is_int($created) || $created <= 0
				|| $auth_time < $created - $skew || $auth_time > $now + $skew
				|| $auth_time > $claims['iat'] + $skew
			) {
				$this->error = 'id_token does not prove fresh authentication';

				return false;
			}
		}

		return true;
	}

	/**
	 * Makes one back channel request to the provider.
	 *
	 * Deliberately not WebFetchApi::fetch(): that cannot set request headers,
	 * and it rewrites the host to a literal IP, which defeats the certificate
	 * check we need here. CurlFetcher would work but defaults to
	 * CURLOPT_SSL_VERIFYPEER false, which is not acceptable for a token
	 * exchange, so the options that matter are set explicitly instead.
	 *
	 * @param string $url Where to send it.
	 * @param ?array $post_data Form fields to post, or null for a GET.
	 * @param array $headers Extra request headers.
	 * @return ?string The response body, or null if the call failed.
	 */
	protected function fetch(string $url, ?array $post_data = null, array $headers = []): ?string
	{
		if (!\function_exists('curl_init')) {
			$this->error = 'curl is not available';

			return null;
		}

		$parsed = Url::create($url, true);

		if (!self::isHttpsEndpoint($url)) {
			$this->error = 'refusing to talk to ' . $url . ' without https';

			return null;
		}

		if (!$this->hostIsAllowed($parsed)) {
			$this->error = $url . ' resolves to a private address and this provider does not allow that';

			return null;
		}

		$ch = curl_init();

		curl_setopt_array($ch, [
			CURLOPT_URL => $url,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_CONNECTTIMEOUT => 10,
			CURLOPT_TIMEOUT => 20,
			CURLOPT_USERAGENT => SMF_USER_AGENT,
			// Not negotiable. See the note on this class.
			CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2,
			CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $headers),
		]);

		if ($post_data !== null) {
			curl_setopt($ch, CURLOPT_POST, true);
			curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($post_data, '', '&'));
		}

		$body = curl_exec($ch);
		$code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
		$curl_error = curl_error($ch);

		curl_close($ch);

		if ($body === false) {
			$this->error = 'request to ' . $url . ' failed: ' . $curl_error;

			return null;
		}

		if ($code < 200 || $code > 299) {
			$this->error = $url . ' answered ' . $code . ': ' . substr((string) $body, 0, 200);

			return null;
		}

		return (string) $body;
	}

	/**
	 * Only HTTPS endpoints without embedded credentials or fragments are allowed.
	 */
	protected static function isHttpsEndpoint(mixed $url): bool
	{
		if (!\is_string($url) || preg_match('~[\x00-\x20\x7f\\\\]~', $url)) {
			return false;
		}

		$parts = parse_url($url);

		return \is_array($parts)
			&& ($parts['scheme'] ?? '') === 'https'
			&& !empty($parts['host'])
			&& !array_key_exists('user', $parts)
			&& !array_key_exists('pass', $parts)
			&& !array_key_exists('fragment', $parts);
	}

	/**
	 * Whether we are willing to send this provider's traffic to this host.
	 *
	 * @param \SMF\Url $url The URL in question.
	 * @return bool Whether to allow it.
	 */
	protected function hostIsAllowed(Url $url): bool
	{
		return $this->resolvesGlobally($url) || !empty($this->provider->settings['allow_private_host']);
	}

	/**
	 * Whether every address this host resolves to is a public one.
	 *
	 * @param \SMF\Url $url The URL in question.
	 * @return bool Whether it is out on the internet.
	 */
	protected function resolvesGlobally(Url $url): bool
	{
		if (empty($url->host)) {
			return false;
		}

		$ips = $url->getIPs();

		if ($ips === []) {
			return false;
		}

		foreach ($ips as $ip) {
			if (!$ip->isValid(FILTER_FLAG_GLOBAL_RANGE)) {
				return false;
			}
		}

		return true;
	}
}
