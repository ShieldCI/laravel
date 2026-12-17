<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use RuntimeException;
use ShieldCI\AnalyzersCore\Support\MessageHelper;

/**
 * Decides what names a secret and what reads as one, for the redaction of uploaded reports.
 *
 * The regex helpers throw when PCRE gives up, so a caller can withhold the text instead of
 * uploading it unredacted.
 *
 * @internal
 */
final class SecretPatterns
{
    public const MASK = '***';

    /** A word part boundary: the start, a separator or a camelCase hump. */
    private const PART = '(?:\A|(?<=[_.:\s-])|(?-i:(?<=[a-z0-9])(?=[A-Z])))';

    /**
     * A name ending in a secret word. "pass" is excluded inside the English words that end in
     * it, and an environment or a copy may follow the word (token_prod, password2).
     */
    private const NAME = '/(?:passw(?:or)?d|passcode|passphrase|pwd|secret|token|api[_.-]?key|(?<!by|com|tres|sur|over|under)pass'
        .'|'.self::PART.'(?:credentials?|(?<=[a-z]{3}[_.]|db[_.])pw|auth|authorization|salt|otp|cvv|cvc|pin(?:[_.-]?code)?|(?<=_)session'
        .'|(?:api|app|access|private|encryption|signing|secret|master|license|service|account|auth|webhook)[_.-]?key(?:[_.-]?id)?))'
        .'(?:[_.-]?(?:\d{1,3}|confirmation|prod|production|staging|dev|live|test|old|new|plain|default|value))?\z/i';

    /** Names of environment variables that hold a secret, beyond the ones NAME matches. */
    private const ENVIRONMENT_NAME = '/(?:(?<!CACHE|FOREIGN|PRIMARY|SORT|PARTITION|ROUTE|LOCK)_KEYS?|_SALT|_DSN|_CREDENTIALS?|_AUTH)\z/';

    private const ALGORITHM = '/\A(?:md5|sha-?\d{1,3}|[hrep]s\d{3}|bcrypt|argon2id?|aes-?\d{3}(?:-\w{3})?|ed25519|x25519|base64|utf-?8\w{0,3}|oauth\d?|hmac|(?:bearer|basic|digest|ntlm|base64:)\s*+)\z/i';

    private const LITERAL = '/\A(?:null|true|false|none|undefined|same-origin|include|omit)\z/i';

    /** Validation rules: one that the framework documents, then any others. */
    private const RULES = '/\A(?:(?:(?:accepted|active_url|alpha|alpha_dash|alpha_num|array|ascii|bail|boolean|confirmed|current_password|date|declined|distinct|email'
        .'|exclude|file|filled|hex_color|image|integer|ip|ipv4|ipv6|json|list|lowercase|mac_address|missing|nullable|numeric|present|prohibited|required'
        .'|sometimes|string|timezone|ulid|uppercase|url|uuid)|(?:accepted_if|after|after_or_equal|any_of|array|before|before_or_equal|confirmed|contains|current_password'
        .'|date_equals|date_format|declined_if|dimensions|doesnt_contain|doesnt_end_with|doesnt_start_with|email|ends_with|enum'
        .'|exclude_(?:if|unless|with|without)|exists|extensions|in|in_array|in_array_keys|mimes|mimetypes'
        .'|missing_(?:if|unless|with|with_all)|not_in|password|present_(?:if|unless|with|with_all)|prohibited_(?:if|if_accepted|if_declined|unless)|prohibits'
        .'|required_(?:if|if_accepted|if_declined|unless|with|with_all|without|without_all|array_keys)|starts_with|unique|url|uuid|alpha|alpha_dash|alpha_num|image|numeric|integer|timezone|distinct):[^|]++'
        .'|(?:between|decimal|digits|digits_between|gt|gte|lt|lte|max|max_digits|min|min_digits|multiple_of|size|same|different):(?:[\d.,-]++|[a-z][A-Za-z_.*-]*+(?:_\d)?)(?=\||\z))'
        .'(?:\|(?!(?:not_)?regex:)[a-z_]++(?::[\w,.:\/-]*+)?)*+(?:\|(?:not_)?regex:.*)?|(?:not_)?regex:\/.*\/[a-z]*+(?:\|.*)?|encrypted(?::\w++)?)\z/';

    /** A label or a sentence that names what it is about: "API token", "The password is wrong." */
    private const SENTENCE = '/\A(?=[A-Z]|.*[.!?]\z)(?i:must (?:be|have|contain|include|match)(?: (?:[a-z-]++|\d{1,3}))++[.!]?|(?=[a-z]++ )(?=.*\b(?:passwords?|passphrase|passcode|tokens?|secrets?|keys?|credentials?)\b)[a-z\',:.!?() -]++)\z/';

    /** A name whose words hold a number: convertIPv4ToIPv6, Mp3ToM4aConverter, bin2base64. */
    public const NUMBERED_NAME = '/\A(?:[a-z]{3,}\d{0,3}(?:2|To)[A-Z]?[a-z]{2,}\d{0,3}'
        .'|(?=.*[A-Z])(?=.*[a-z]{4})(?:[A-Z]\d[a-z](?=[A-Z][a-z]{3}|[A-Z]\d[a-z])|[A-Z]{0,3}[a-z]{2,}+|(?:As|By|In|Is|Of|On|To)(?![a-z])|[A-Z]{1,4}[a-z]?(?=\d)|[A-Z]{2,5}(?=[A-Z][a-z]|\z)|\d{1,4}(?![a-z]))++)\z/';

    private const CLASS_REFERENCE = '/\A\\\\?[A-Z][A-Za-z]*+(?:\\\\{1,2}[A-Z][A-Za-z]*+)++(?:@[a-z][A-Za-z]*+)?\z/';

    public const PLACEHOLDER = '/\A(?::[a-z_]++|%s|\{[a-zA-Z_]*+\}|\$\{[A-Za-z_]\w*+\}|\$\(.*\)|\{\{.*\}\}|<\/?[a-z_ -]++>|(?:%[\d$.]*+[a-z]|[^A-Za-z0-9])++)\z/';

    /** A regular expression, told from base64 by a class, an escape or a group option. */
    private const EXPRESSION = '/\A([\/~#]).*(?:\\\\[AbdsSwWz]|\(\?|\[[^\]]++\]).*\1[imsuxADU]*+\z/';

    private const AUTH_VALUE = '/\A(?:none|basic|session|token|api|web|sanctum|jwt|guest|verified)\z/';

    public static function isSecretName(string $name): bool
    {
        // A class, a route, a sentence or a flag (showPassword) that ends in the word names
        // something else.
        return strpbrk($name, "\\/ \t") === false && self::matches(self::NAME, $name)
            && ! self::matches('/\A(?:is|has|show|can|should|needs|requires|toggle)(?:[A-Z]|_)/', $name);
    }

    /** A name for a list of secrets. "tokens" alone is left out: a lexer has those too. */
    public static function isSecretList(string $name): bool
    {
        return self::matches('/(?:passwords|secrets|(?:api|access|auth|secret|bearer)[_.-]?(?:key|token)s)\z/i', $name) && ! str_contains($name, '\\');
    }

    public static function isSecretVariable(string $name): bool
    {
        return self::isSecretName($name) || self::matches(self::ENVIRONMENT_NAME, $name);
    }

    /**
     * Whether a value given to a secret name is no secret itself: a validation rule, a cast, a
     * class, a placeholder or a message about it. Core already draws that line for a quoted
     * value under a key, so it is asked first.
     */
    public static function isHarmlessValue(string $value, string $name): bool
    {
        if (strlen($value) < 2 || ! self::hasWordCharacter($value)) {
            return true;
        }

        foreach ([self::LITERAL, self::ALGORITHM, self::RULES, self::SENTENCE, self::CLASS_REFERENCE, self::PLACEHOLDER, self::EXPRESSION] as $pattern) {
            if (self::matches($pattern, $value)) {
                return true;
            }
        }

        // 'password' => 'Password' is a label.
        if (strcasecmp($value, $name) === 0 || self::isReference($value)) {
            return true;
        }

        if (self::matches('/auth\z/i', $name) && self::matches(self::AUTH_VALUE, $value)) {
            return true;
        }

        $word = match (true) {
            self::matches('/token/i', $name) => 'token',
            self::matches('/secret/i', $name) => 'secret',
            self::matches('/key/i', $name) => 'api_key',
            default => 'password',
        };
        $entry = "'{$word}' => '{$value}'";

        return MessageHelper::sanitizeErrorMessage($entry, PHP_INT_MAX) === $entry;
    }

    /** Whether a value only names where a secret is: $token, data.token. */
    public static function isReference(string $value): bool
    {
        return self::matches('/\A(?:\$|[A-Za-z_]++\.)[A-Za-z_]/', $value) && self::isSecretName(rtrim(ltrim($value, '$'), '`.,;'));
    }

    /**
     * Whether a run of letters and digits looks generated rather than named: it changes between
     * upper case, lower case and digits far more often than words and versions do.
     */
    public static function looksGenerated(string $run): bool
    {
        $length = strlen($run);

        if ($length < 10 || ctype_digit($run) || self::matches(self::NUMBERED_NAME, $run)) {
            return false;
        }

        $pieces = self::count('/[A-Z]?[a-z]++|[A-Z]++|\d++/', $run);

        // SesV2Client and createArgon2idDriver have a digit or two.
        if (self::count('/\d/', $run) >= 3) {
            return $pieces >= 4
                && ($length / $pieces <= 3.2 || ($length >= 20 && $length / $pieces <= 4))
                && ! self::matches('/\A\d++(?:x\d++)++\z/', $run);
        }

        return $length >= 16 && strlen((string) count_chars($run, 3)) >= 6
            && ($length / $pieces < 2.6
                || self::matches('/\A(?=.*[bcdfghjklmnpqrstvwxz]{7})[a-z]++\z|\A(?=.*[BCDFGHJKLMNPQRSTVWXZ]{7})[A-Z]++\z/', $run));
    }

    /** Whether a quoted literal has the mix of characters a chosen password has. */
    public static function looksLikePassword(string $value): bool
    {
        $length = strlen($value);

        return $length >= 8 && $length <= 64
            && self::matches('/\A(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[^\s\/\\\\<>(){}\[\]|\'"`]++\z/', $value)
            && ! self::matches('/%\d|\A[\w.+-]++@[\w-]++(?:\.[\w-]++)*+\z|\#[0-9A-F]{3,8}\b|[?&]\w++=/', $value);
    }

    public static function mixesLettersAndDigits(string $value): bool
    {
        return self::matches('/[A-Za-z]/', $value) && self::matches('/\d/', $value);
    }

    public static function hasWordCharacter(string $value): bool
    {
        return self::matches('/[A-Za-z0-9\x80-\xFF]/', $value);
    }

    public static function matches(string $pattern, string $subject): bool
    {
        return self::count($pattern, $subject, 1) === 1;
    }

    /**
     * @param  callable(array<array-key, string>): string  $callback
     */
    public static function replace(string $pattern, callable $callback, string $subject): string
    {
        return preg_replace_callback($pattern, $callback, $subject)
            ?? throw new RuntimeException('Redaction failed: '.preg_last_error_msg());
    }

    /**
     * Split into the text between the matches (even offsets) and the matches (odd offsets).
     *
     * @param  string  $pattern  A pattern with exactly one capturing group, around all of it.
     * @return list<string>
     */
    public static function split(string $pattern, string $subject): array
    {
        $parts = preg_split($pattern, $subject, -1, PREG_SPLIT_DELIM_CAPTURE);

        return $parts === false ? throw new RuntimeException('Redaction failed: '.preg_last_error_msg()) : $parts;
    }

    private static function count(string $pattern, string $subject, ?int $limit = null): int
    {
        $count = $limit === 1 ? preg_match($pattern, $subject) : preg_match_all($pattern, $subject);

        return $count === false ? throw new RuntimeException('Redaction failed: '.preg_last_error_msg()) : $count;
    }
}
