<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use RuntimeException;
use ShieldCI\AnalyzersCore\Support\MessageHelper;

/**
 * Hides secrets in prose, configuration text and the text inside string literals.
 *
 * Text that holds none comes back byte for byte, line breaks, tabs and colour codes included.
 *
 * @internal
 */
final class TextRedactor
{
    public const WITHHELD = '[withheld: redaction failed]';

    /** What core's message redaction needs to see before it can hide anything. */
    private const TRIGGER = '/[=:@\x1B]|bearer|basic|password|mysql|mariadb|AKIA|gh[pousr]_|github_pat_|[sr]k_|xox|eyJ/i';

    private const PRIVATE_KEY = '/(-----BEGIN (?:[A-Z0-9]++ )*?PRIVATE KEY-----)((?:[^-]++|-(?!----END ))*+)/';

    /** A token recognisable by its prefix, however little of it is left. */
    private const PREFIXED = '/(?<![A-Za-z0-9])((?:[srp]k_(?:live|test)_|whsec_|gh[pousr]_|github_pat_|glpat-|xox[abeoprs]-|base64:)(?=[\w+\/=-]{4})|(?-i:A[KS]IA)(?=[0-9A-Z]{8})|(?-i:eyJ)(?=[\w-]{10}))[\w+\/=-]++(?:\.[\w-]{10,}+)*+/';

    /** scheme://user:password with the rest cut off; a port is digits only. */
    private const CUT_USERINFO = '~(\w++://)[^\s/:@\'"{}$\[\]]*+:(?!\d{1,5}+(?:[^\w]|\z)|[{$%*\[]|port\b)[^\s/@\'"]++(?=[\s\'"]|\z)~';

    /** A secret word followed by a value holding a letter and a digit. */
    private const NAMED = '/(?<![\w$>-])((?:passw(?:or)?d|pwd|passphrase|passcode|secret|token|credentials?|api[ _-]?key)["\'`]?'
        .'(?:(?:[ \t]++(?:is|was|value|of|now)\b|[ \t]*+[:=]>?)++[ \t]*+["\'`]?|[ \t]++["\'`]))'
        .'(?=[^\s"\'`]{0,250}[A-Za-z])(?=[^\s"\'`]{0,250}\d)((?!\*{3})[^\s"\'`<>(){}\[\],;&$\/\\\\:]{6,})(?![(\/\\\\:])/i';

    /** A "$" in it is left to the caller, as it may start a variable. */
    private const USERINFO = '~(\w++://)([^\s/:@\'"{}<>]*+:[^\s/@\'"{}<>]++)(?=@)~';

    private const SQL_PASSWORD = '/(\bidentified\s++(?:with\s++\S++\s++)?by\s++(?:password\s++)?["\'])[^"\']++/i';

    private const TOKEN = '~([A-Za-z0-9][A-Za-z0-9+/_\~.-]{8,}[A-Za-z0-9+/_\~-]={0,2})~';

    /** Public identifiers that only look generated. */
    private const PUBLIC_ID = '/\A(?:(?:GHSA|PKSA|CVE|SNYK)-|sha(?:1|256|384|512)-|(?-i:G-[A-Z0-9]{10}\z))/i';

    /** An absolute path on the machine, whose random parts are temporary or release directories. */
    private const DIRECTORY = '~\A(?:app|applications|builds?|code|data|etc|home|library|mnt|opt|private|root|runner|srv|tmp|users|usr|var|workspace|www)/~i';

    /** The host in front of a path, which is an address and no credential. */
    private const HOST = '~(\A(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+(?:/|\z))~';

    private const FILE_NAME = '/\.(?:php|js|mjs|cjs|css|map|json|lock|html?|svg|png|jpe?g|gif|webp|ico|woff2?|ttf|txt|log|ya?ml|xml|md)\z/i';

    /** A command of an SVG path, such as h24v24H0z. */
    private const DRAWING = '/\A(?:[MmLlHhVvCcSsQqTtAaZz]{0,2}-?\.?\d++)++[Zz]?\z/';

    /** An expression that core hides as a value although it only names where the value comes from. */
    private const CODE = '/\A[{(\[]*+(?:'
        .'\$(?:this|request|[a-z][A-Za-z_]*+(?=->|\?->|\}))(?:\??->[a-zA-Z_]++(?:\(\)?+)?)*+\}*+'
        .'|(?:new[ ])?\\\\?[A-Za-z_]++(?:\\\\[A-Za-z_]++)*+(?:::[A-Za-z_]++)?\((?:\$[a-zA-Z_]++(?:\??->[a-zA-Z_]++)*+|\d{0,4})'
        .'|(?:env|config|getenv|session|request|input|\$[a-z]\w*+\??->(?:input|get|query|post|header|json|string|cookie|validated|option|argument))\([\'"][\w.-]++[\'"]?'
        .')[)\]}.,;\'"`]*+\z/';

    /** Interpolated user info, and a placeholder naming an environment variable. */
    private const INTERPOLATED = '/\A["\']?+\$?+\{[$:]?+[\w>\[\]\'-]++\}(?::\{\$?+[\w>\[\]\'-]++\})?+["\']?+\z/';

    /** Words that stand for a value in a "key = value" pair that is being explained. */
    private const PLACEHOLDER_WORD = '/\A(?:true|false|null|none|values?|pairs?|expired|missing|invalid|required|empty|revoked|denied|reset|failed|attempts'
        .'|new|composer|chmod|tokens?|credentials?|authentication|authorization|auth|scheme|prefix|headers?|:|\*++|\.{3})[.,:"\'`]?\z/i';

    /** A PHPDoc type, up to the space that a generic type may hold. */
    private const TYPE = '/\A(?:\??(?:(?:non|falsy|empty|numeric|class|literal|lowercase|positive|negative)-)*+'
        .'(?:string|int|integer|bool|boolean|float|array|list|iterable|object|mixed|callable|resource|null)(?:<[^\s"\']*+)?(?:\[\])*+\|?|\*[A-Z]++\*)++[\])}>.,]*+\z/';

    /** Prose that goes on after "APP_KEY= " or "api_token: ". */
    private const PROSE_WORD = '/\A(?:lines?|entry|followed|is|in|and|or|to|from|with|by|the|an?|this|these|do|add|use|set|see|store|keep|move|remove)\z/';

    /** A commit in the address of a repository. */
    private const COMMIT = '~/(?:blob|commits?|tree|raw|compare)/(?=[0-9a-f]{7,40}(?:/|\z))~';

    private const PRIVATE_ADDRESS = '/\A(?:10|172|192)(?:\.\d{1,3}){3}\z/';

    /**
     * @param  bool  $hidesGenerated  Whether words that only look generated are hidden as well.
     *
     * @throws RuntimeException when a pattern fails to run
     */
    public function redact(string $text, bool $hidesGenerated = true): string
    {
        $text = SecretPatterns::replace(
            self::PRIVATE_KEY,
            fn (array $match): string => $match[1].$this->mask($match[2]),
            $text
        );

        $parts = SecretPatterns::split('/(\r\n|\n|\r)/', $text);
        $valueIsNext = false;

        foreach ($parts as $index => $part) {
            if ($index % 2 === 1 || trim($part) === '') {
                continue;
            }

            $parts[$index] = $valueIsNext && SecretPatterns::matches('/\A\s*+\S{6,}+\s*+\z/', $part) && SecretPatterns::mixesLettersAndDigits($part)
                ? $this->mask($part)
                : $this->redactLine($part, $hidesGenerated);
            $valueIsNext = SecretPatterns::matches('/(?:password|passwd|secret|token|key)["\']?\s*+(?:=>?|:)\s*+\z/i', $part);
        }

        return implode('', $parts);
    }

    /**
     * Hide only what is recognisable without its context, in a line that may be code or text.
     *
     * @param  bool  $isText  Whether it is known to be text, where no word is an identifier.
     */
    public function redactRecognisable(string $line, bool $isText): string
    {
        $line = $this->redactPrefixed($line, 4);

        return $isText ? $this->maskGenerated($line) : $line;
    }

    /**
     * Hide what is a secret wherever it stands, in code or in text: the user and the password of
     * a URL, and a long token with a known prefix.
     */
    public function redactAnywhere(string $line, bool $isInterpolated = true): string
    {
        $line = $this->redactPrefixed($line, 16);

        return SecretPatterns::replace(
            self::USERINFO,
            static fn (array $match): string => str_contains($match[2], '$') && ($isInterpolated || SecretPatterns::matches('/\A[^:]*+:\$[A-Z_]++\z/', $match[2]))
                ? $match[0]
                : $match[1].'***:***',
            $line
        );
    }

    private function redactPrefixed(string $line, int $length): string
    {
        // { base64:true } is code.
        return SecretPatterns::replace(
            self::PREFIXED,
            static fn (array $match): string => strlen($match[0]) >= strlen($match[1]) + $length && SecretPatterns::matches('/\d/', substr($match[0], strlen($match[1])))
                ? $match[1].SecretPatterns::MASK
                : $match[0],
            $line
        );
    }

    /**
     * Replace every line's text, keeping the line breaks and the indentation.
     */
    public function mask(string $text): string
    {
        return SecretPatterns::replace('/[^\s][^\r\n]*+/', static fn (): string => SecretPatterns::MASK, $text);
    }

    /**
     * Replace the words of a text that look generated.
     */
    private function maskGenerated(string $text): string
    {
        $parts = SecretPatterns::split(self::TOKEN, $text);

        foreach ($parts as $index => $part) {
            if ($index % 2 === 0 || $this->isPathOrClass($part, $parts[$index - 1])) {
                continue;
            }

            $host = str_ends_with($parts[$index - 1], '://') || str_ends_with($parts[$index - 1], '@')
                ? SecretPatterns::split(self::HOST, $part)[1] ?? ''
                : '';
            $parts[$index] = $host.$this->maskToken(substr($part, strlen($host)));
        }

        return implode('', $parts);
    }

    private function isPathOrClass(string $token, string $before): bool
    {
        return (SecretPatterns::matches(self::DIRECTORY, $token) && SecretPatterns::matches('~(?<![/\w])/\z~', $before))
            || (SecretPatterns::matches('/\A[A-Z][A-Za-z0-9]*+\z/', $token) && SecretPatterns::matches('/(?<![a-z0-9])[A-Z][A-Za-z0-9]*+\\\\{1,2}\z/', substr($before, -64)));
    }

    private function maskToken(string $token): string
    {
        if (SecretPatterns::matches(self::PUBLIC_ID, $token) || SecretPatterns::matches(self::FILE_NAME, $token) || SecretPatterns::matches(self::DRAWING, $token)) {
            return $token;
        }

        $components = explode('/', $token);
        $generated = array_filter($components, $this->isGenerated(...));

        if (count($generated) === 1 && ctype_xdigit(implode('', $generated)) && SecretPatterns::matches(self::COMMIT, $token)) {
            return $token;
        }

        if ($generated === []) {
            return $token;
        }

        if (count($generated) > 1 || strpbrk($token, '+=') !== false) {
            return SecretPatterns::MASK;
        }

        return implode('/', array_replace($components, array_fill_keys(array_keys($generated), SecretPatterns::MASK)));
    }

    private function redactLine(string $line, bool $hidesGenerated): string
    {
        $indent = substr($line, 0, strspn($line, " \t"));
        $body = substr($line, strlen($indent));

        $body = $this->redactAnywhere($body);

        if (SecretPatterns::matches(self::TRIGGER, $body)) {
            $body = $this->redactKeyed($body);
        }

        $body = SecretPatterns::replace(self::PREFIXED, static fn (array $match): string => $match[1].SecretPatterns::MASK, $body);
        $body = SecretPatterns::replace(self::CUT_USERINFO, static fn (array $match): string => $match[1].'***:***', $body);
        $body = SecretPatterns::replace(self::SQL_PASSWORD, static fn (array $match): string => $match[1].SecretPatterns::MASK, $body);
        $body = SecretPatterns::replace(self::NAMED, static function (array $match): string {
            $value = rtrim($match[2], '.!?');

            return SecretPatterns::isHarmlessValue($value, 'password') || SecretPatterns::matches(self::FILE_NAME, $value)
                ? $match[0]
                : $match[1].SecretPatterns::MASK.substr($match[2], strlen($value));
        }, $body);

        return $indent.($hidesGenerated ? $this->maskGenerated($body) : $body);
    }

    /**
     * Core's message redaction, less what it changes in text that holds no secret.
     *
     * It folds control characters, drops colour codes and reads code after a key as the key's
     * value ("$token = Str::random(60)"). Its output is aligned with the text it was given, and
     * each part it hid that is plainly code is put back.
     */
    private function redactKeyed(string $line): string
    {
        $redacted = MessageHelper::sanitizeErrorMessage($line, PHP_INT_MAX);
        $plain = SecretPatterns::replace('/[\x00-\x1F\x7F]++/', static fn (): string => ' ', $line);

        if (str_contains($line, "\x1B")) {
            $visible = SecretPatterns::replace('/\x1B\[[\d;]*+[mK]/', static fn (): string => '', $line);

            if ($redacted === SecretPatterns::replace('/[\x00-\x1F\x7F]++/', static fn (): string => ' ', $visible)) {
                return $line;
            }
        }

        $restored = $this->restoreCode($redacted, $plain);

        return $restored === $plain ? $line : $restored;
    }

    private function restoreCode(string $redacted, string $original): string
    {
        $parts = SecretPatterns::split('/(\*{3}(?:\.\*\.\*\.\*|:\*{3}(?=@))?)/', $redacted);
        $last = count($parts) - 1;

        $result = $parts[0];
        $offset = strlen($parts[0]);

        for ($index = 2; $index <= $last; $index += 2) {
            $end = $index === $last
                ? strlen($original) - strlen($parts[$index])
                : ($parts[$index] === '' ? $offset : strpos($original, $parts[$index], $offset));

            if ($end === false) {
                return $redacted;
            }

            $hidden = substr($original, $offset, $end - $offset);
            $result .= ($this->isCode($hidden, substr($result, -500)) ? $hidden : $parts[$index - 1]).$parts[$index];
            $offset = $end + strlen($parts[$index]);
        }

        return $result;
    }

    /**
     * Whether a part core hid only refers to a value. $before is the text shown in front of it.
     */
    private function isCode(string $hidden, string $before): bool
    {
        if (! SecretPatterns::hasWordCharacter($hidden)
            // The value is hidden already, and markup follows it.
            || str_starts_with($hidden, SecretPatterns::MASK.'<')
            || SecretPatterns::matches(self::INTERPOLATED, $hidden)
            || SecretPatterns::matches(self::CODE, $hidden)
            || SecretPatterns::matches(self::PLACEHOLDER_WORD, $hidden)
            || SecretPatterns::matches(SecretPatterns::PLACEHOLDER, rtrim($hidden, '.,;"\'`)'))
            || SecretPatterns::matches(self::PRIVATE_ADDRESS, $hidden)
            || SecretPatterns::matches(self::TYPE, $hidden)) {
            return true;
        }

        if (SecretPatterns::matches(self::PROSE_WORD, $hidden) && SecretPatterns::matches('/\w[:=][ \t]\z/', substr($before, -3))) {
            return true;
        }

        // ApiKey::unguard()
        if (str_starts_with($hidden, ':') && str_ends_with($before, ':')) {
            return true;
        }

        // "acme/jwt-auth": composer ..., and 'App\A::resetPassword': new ..., name no key.
        if (SecretPatterns::matches('/(["\'`])[^"\'`\s]*(?:\/|::|\\\\)[^"\'`\s]*+\1[ \t]*+[:=][ \t]*+\z/', $before)) {
            return true;
        }

        // "'?token=', then ...": the quote closed a string that ends in the name.
        if (SecretPatterns::matches('/[\'"]\z/', $before) && SecretPatterns::matches('/\A[.,;:)]?\s/', $hidden)) {
            return true;
        }

        // 'current_password:web' names a guard.
        if (str_ends_with($before, 'current_password:') && SecretPatterns::matches('/\A[a-z]++(?:[_-][a-z]++)*+(?:\|.*|\W*+)\z/', $hidden)) {
            return true;
        }

        // 'api:token:failed:'.$ip
        if (str_ends_with($hidden, ':') && SecretPatterns::matches('/\A[a-z_:-]++\z/', $hidden) && SecretPatterns::matches('/[\w-]:[\w-]++:\z/', $before)) {
            return true;
        }

        // array{password: array{'required', 'string'}}
        if (SecretPatterns::matches('/\A(?:array|list)[{<][^\'"]*+\'([^\']++)\'?\z/', $hidden)) {
            return SecretPatterns::isHarmlessValue(trim(substr($hidden, (int) strpos($hidden, "'")), "'"), 'password');
        }

        // array{password: App\Secret}: a constant string would be quoted.
        if (SecretPatterns::matches('/\A[?\\\\A-Za-z][^\'"]*+\z/', $hidden) && SecretPatterns::matches('/\b(?:array|object)\{(?:[^{}]++|(\{(?:[^{}]++|(?1))*+\}))*+\z/', $before)) {
            return true;
        }

        return SecretPatterns::isReference($hidden);
    }

    private function isGenerated(string $component): bool
    {
        $runs = array_values(array_filter(SecretPatterns::split('/([^A-Za-z0-9]++)/', $component), 'ctype_alnum'));

        if (SecretPatterns::matches(self::PUBLIC_ID, $component) || SecretPatterns::matches(SecretPatterns::NUMBERED_NAME, $component)) {
            return false;
        }

        foreach ($runs as $run) {
            if (SecretPatterns::looksGenerated($run)) {
                return true;
            }
        }

        // Groups too short to judge alone, as in a UUID or a licence key.
        $joined = implode('', $runs);

        return strlen($joined) >= 16
            && strlen($joined) / count($runs) >= 4
            && count(SecretPatterns::split('/((?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z]))/', implode('-', $runs))) >= 11;
    }
}
