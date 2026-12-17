<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use RuntimeException;
use Throwable;

/**
 * Hides the secrets in a window of source lines, keeping the code around them.
 *
 * Only string literals, numbers given to a secret name, comments and configuration values are
 * ever replaced. Every line is tokenised by itself, because a window can open inside a string, or
 * hold a line whose closing quote was cut off, and every quote after that would be read inside
 * out. The brackets and the pending key carry over from line to line, so an argument or a value
 * on a line of its own is still recognised.
 *
 * @internal
 */
final class SourceRedactor
{
    private const CONFIGURATION_FILE = '/(?:\A|\/)(?:\.env[^\/]*|[^.\/]+|\.[^.\/]+)\z|\.(?:env|ini|conf|cnf|cfg|ya?ml|toml|neon|properties|sh|bash|txt|md|example|dist)\z/i';

    private const CONFIGURATION_LINE = '/\A(\s*(?:[#;]+\s*)?(?:(?:export|set|ENV|ARG|-)\s+)?["\']?([A-Za-z][\w.-]*+)["\']?(?:\s*+=(?!>)\s*+|\s*+:\s++))(\S.*)\z/s';

    /** An unquoted value inside code, which is text: an .env line in a heredoc, or a query string. */
    private const BARE_VALUE = '/(?<![\w$:.\'"\\\\-])(?<![-=]>)(([A-Za-z][\w.-]*+)(=|:[ \t]++(?:(?:bearer|basic|digest|token)[ \t]++)?+|[ \t]++=[ \t]++)([^\s\'"`$(){}\[\]<>;,&]++))(?=[\s;,"\'&]|<[\/a-z!]|\z)/i';

    private const PASSWORD_FIELD = '/(\stype=["\']password["\'][^>]{0,250}?\svalue=|\svalue=(?=(?:"[^"]{0,250}+"|\'[^\']{0,250}+\')[^>]{0,250}?\stype=["\']password["\']))("[^"{]*+(?:"|\z)|\'[^\'{]*+(?:\'|\z))/i';

    /** A comment that ends in the value of the secret it names. */
    private const COMMENT_VALUE = '/((?:passw(?:or)?d|pwd|\bpass|passphrase|passcode|secret|token|api[ _-]?key)[ \t]*+[:=][ \t]*+)([^\s"\'`(){}<>:\/\\\\]{4,})([ \t]*+)\z/i';

    /** A note such as "use password 'letmein'", "pwd hunter2go" or "admin:hunter2go". */
    private const COMMENT_NOTE = '/(\b(?:passw(?:or)?d|pwd|pass(?![ \t]++["\'`])|passphrase|admin|root|login)(?:[ \t]*+[:\/][ \t]*+|[ \t]++))'
        .'(["\'`])?(?(2)([^\s"\'`$(){}<>:\/\\\\]{4,})(?=\2)|((?=[^\s.,;]{0,250}[A-Za-z])(?=[^\s.,;]{0,250}\d)[^\s"\'`$(){}<>:\/\\\\.,;]{6,})(?![\w(:\/\\\\]))/i';

    private const COMMENT_WORD = '/\A(?:string|int|integer|bool|boolean|array|object|null|none|true|false|mixed|void|required|optional|missing|expired|invalid|empty|hashed|encrypted|plain|hidden|redacted|unused|deprecated|todo|tbd|yes|here|below|above)[.,;]?\z/i';

    /** A literal that ends where a secret is to be appended: '?token=', 'Authorization: Bearer '. */
    private const OPEN_ENDED = '/(?:(?:\A|[?&;\s])([\w.-]++)=|\A([\w-]++):[ \t]*+(?:(?:bearer|basic|digest|token)[ \t]++)?+)\z/i';

    /**
     * A JavaScript regular expression, where a value or an argument is expected. The last slash
     * of a tag ends none: <form action=/login title="x"></form>.
     */
    private const EXPRESSION = '~(?<=[(=,:|&!]|[(=,:|&] )/(?![/*])(?:[^/\\\\[]|\\\\.|\[(?:[^\]\\\\]|\\\\.){0,250}+\])++/(?!(?<=</)[a-z][\w:.-]*+>)~i';

    /** A quoted text that is given to a name, which an expression does not hold. */
    private const GIVEN_TEXT = '/[\w\]"\']\s*+[=:]\s*+(?:"[^"()\[\]\\\\*+]++"|\'[^\'()\[\]\\\\*+]++\')/';

    /** A language whose quoted strings hold a "$" as it is. */
    private const OTHER_LANGUAGE = '/\.(?:vue|svelte|[cm]?[jt]sx?|json|html?|ya?ml|toml|css|s[ac]ss|less)\z/i';

    /**
     * A quote that opens no string: "users' keys", or a lone one in the text between two tags.
     * Whole strings are matched as well, so a quote inside of one or at its end is passed over.
     */
    private const LOOSE_QUOTE = '/(?<text>(?<=[a-z]s)\'(?=[\s<.,]))|\'(?:[^\'\\\\]|\\\\.)*+(?:\'|\z)|"(?:[^"\\\\]|\\\\.)*+(?:"|\z)|`(?:[^`\\\\]|\\\\.)*+(?:`|\z)'
        .'|<\/?[a-z][\w:.-]*+(?:\s(?:[^<>"\'`]|"[^"]*+"|\'[^\']*+\'){0,200}+)?>(?<node>[^<>]*+)(?=<[\/a-z!])/i';

    /** A "#" that starts no comment, as in a selector: any but one in front of a line of text. */
    private const HASH = '/(?:\A|@php\b)\s*+#(?=[\s\[])(*SKIP)(*FAIL)|#/';

    /** An attribute of static markup. */
    private const ATTRIBUTE = '/(?<=\s)[\w:.@-]++="[^"$]*+\$[^"]*+(?:"|\z)/';

    /** Closes the lines of a template while they are read as one text. */
    private const GLUE = "\x06";

    /** An attribute whose value is code, unless its quotes are escaped: :token, @click, v-on:click, x-data. */
    private const EXPRESSION_ATTRIBUTE = '(?:[:@]|v-|x-(?:data|init|show|bind|on|text|html|model|effect|if|for|id)(?=[:.=]))[\w.:-]*+';

    /**
     * The parts of a template that are code of their own, whatever quotes they stand in: a
     * comment or an echo, and then the value of an attribute that is code, which may hold some.
     * The groups are what precedes one, its start, the code and its end. An echo that is a value
     * may be cut short, and an attribute goes on over several lines only after an open bracket,
     * as one that was cut would take in the next one.
     */
    private const TEMPLATE_CODE = [
        '/(?|()(\{\{--|<!--)((?:(?!\{\{--|<!--|--\}\}|-->)[^\x06])*+)(--\}\}|-->)|()(\{\{--)((?:(?!\{\{|\{!!|--\}\}).)*+)(--\}\})'
            .'|()(@?(?:\{\{(?!--)|\{!!))((?:(?!\{\{|\{!!).)*?)(\}\}|!!\})|()(@?(?:\{\{(?!--)|\{!!))([^\x06]*+)())/s',
        '/(?|((?<![^\s\x06])'.self::EXPRESSION_ATTRIBUTE.'="(?![^"]*&(?:quot|#0?39);))()([^"\x06]*+(?:(?<=[\[{(,]|[\[{(,]\r)\x06[^"]*+(?="))?+)()'
            .'|((?<![^\s\x06])'.self::EXPRESSION_ATTRIBUTE.'=\'(?![^\']*&(?:quot|#0?39);))()([^\'\x06]*+)())/s',
    ];

    /**
     * What stands for such a part, with the line ends it holds, while the text around it is read:
     * its number, in two digits that no word, quote or bracket is made of, and so many of them
     * that a "^~" in front of it is not taken for its start.
     */
    private const STAND_IN = '/(\^[!~]{8,}+\^)/';

    /** A text that could be taken for the start of a stand-in, or a byte that is used here. */
    private const STAND_IN_LIKE = '/[\x01-\x08]|\^[!~]{8}/';

    private const SCHEME = '/\A(?:bearer|basic|digest|token)\s++/i';

    private const BASE64_LINE = '/\A([\s\'".]*)([A-Za-z0-9+\/]{4,}={0,2})((?:\\\\n|[\s\'".,;])*)\z/';

    /**
     * Calls that take a secret, with the position of each. An empty list means all of them.
     */
    private const SECRET_ARGUMENTS = [
        'withtoken' => [0], 'withbasicauth' => [1], 'withdigestauth' => [1], 'setauth' => [1],
        'redis::auth' => [], 'connect' => [2], 'pdo' => [2], 'mysqli' => [2], 'mysqli_connect' => [2], 'pg_connect' => [], 'ftp_login' => [2],
        'login' => [1], 'signin' => [1], 'authenticate' => [1], 'bcrypt' => [], 'password_hash' => [0],
        'password_verify' => [0], 'hash::make' => [0], 'hash::check' => [0], 'hash_equals' => [],
        'hash_hmac' => [2], 'crypt' => [], 'encrypt' => [], 'crypt::encrypt' => [], 'crypt::encryptstring' => [],
        'jwt::encode' => [1], 'jwt::decode' => [1], 'openssl_encrypt' => [2], 'openssl_decrypt' => [2],
        'stripeclient' => [0], 'stripe::setapikey' => [0],
    ];

    /** Calls whose first argument names what to look up. */
    private const LOOKUPS = [
        'env', 'env::get', 'getenv', 'config', 'config::get', 'get', 'input', 'post', 'query', 'string', 'str', 'header', 'cookie',
        'old', 'json', 'session', 'validated', 'route', 'option', 'argument', 'ask', 'secret', 'pull', 'value',
        'hash', 'hash_hmac', 'hash_file', 'hash_pbkdf2', 'cache', 'cache::get', 'cache::remember', 'session::get', 'constant',
        'request', '__', 'trans', 'app', 'resolve', 'optional', 'data_get', 'arr::get',
        'entangle', 'db::table', 'db::connection', 'cache::store', 'storage::disk', 'auth::guard', 'has',
    ];

    /** Calls that shape a value rather than supply it. */
    private const HELPERS = [
        '$', 'jquery', 'driver', 'where', 'unique', 'exists', 'explode', 'implode', 'str_replace', 'preg_replace', 'preg_match', 'date', 'class_basename', 'str_starts_with', 'is_a',
        'uniqid', 'only', 'except', 'password', 'text', 'confirm', 'in_array', 'array_key_exists', 'property_exists', 'method_exists', 'filter_var',
    ];

    /** Calls that take several names, or a name and a label, instead of a name and its value. */
    private const NAME_LISTS = [
        'only', 'except', 'has', 'hasany', 'filled', 'anyfilled', 'missing', 'exists', 'makehidden', 'makevisible', 'compact',
        'select', 'addselect', 'pluck', 'dropcolumn', 'renamecolumn', 'hascolumn', 'hascolumns', '__', 'trans', 'trans_choice',
        'in_array', 'str_contains', 'str_replace', 'str_starts_with', 'str_ends_with', 'explode', 'asserthas', 'index', 'unique',
        'reset', 'createtoken', 'can', 'cannot', 'allows', 'denies', 'authorize', 'resource', 'apiresource', 'assertsame', 'assertequals', 'foreignid', 'foreign', 'references', 'sendresetlink', 'middleware', 'alias', 'view', 'orderby', 'sortby',
        'groupby', 'on', 'join', 'leftjoin', 'extend', 'singleton', 'bind', 'get', 'post', 'put', 'patch', 'delete',
    ];

    /** Calls whose result is compared as their argument would be. */
    private const WRAPPERS = ['trim', 'ltrim', 'rtrim', 'strval', 'base64_decode', 'urldecode'];

    private const VALUE_KEYWORDS = ['true', 'false', 'null'];

    private const CONTROL_KEYWORDS = [
        'if', 'elseif', 'while', 'for', 'foreach', 'switch', 'match', 'return', 'echo', 'print', 'and', 'or', 'xor', 'fn',
        'function', 'use', 'catch', 'isset', 'empty', 'unset', 'exit', 'die', 'throw', 'else', 'yield', 'clone', 'include', 'require',
    ];

    private const REQUEST = ['$request', '$_GET', '$_POST', '$_REQUEST', '$_SERVER', '$_COOKIE'];

    private const COMPARISONS = [T_IS_EQUAL, T_IS_IDENTICAL, T_IS_NOT_EQUAL, T_IS_NOT_IDENTICAL];

    /** What a line of a multi-line secret does not hold. */
    private const CODE_LINE = '/[{}(]|;\s*+\z|\s=|=[>\'"]|->|\w:\s|<\/?\w|,\s*+\z/';

    /** Closes the tokens of a line. No token of PHP's own has an empty text. */
    private const LINE_END = [T_WHITESPACE, ''];

    private const MAX_STRAY_BRACKETS = 200;

    /** @var list<string> */
    private array $hidden = [];

    private bool $isConfigFile = false;

    private bool $isTranslation = false;

    /** Whether the file may hold an expression such as /['"]/, whose quotes open no string. */
    private bool $isScript = false;

    private bool $isPhp = true;

    /** Whether a "#" in the file starts a comment. */
    private bool $hasHashComments = true;

    private bool $isInMarkup = false;

    /** @var list<array{string, string, string, bool}> The start, code and end, and whether it is the value of a secret. */
    private array $templateCode = [];

    /** The quote of a secret string that the last read() left open. */
    private ?string $openSecret = null;

    public function __construct(private readonly TextRedactor $text = new TextRedactor) {}

    /**
     * @param  array<int, string>  $lines  Source lines by line number.
     * @return array<int, string> The same numbers, each line with its secrets replaced.
     */
    public function redact(array $lines, string $file = ''): array
    {
        $file = str_replace('\\', '/', $file);
        $this->hidden = [];

        try {
            $this->isConfigFile = SecretPatterns::matches('/(?:\A|\/)config\/.+\.php\z/', $file);
            $this->isTranslation = SecretPatterns::matches('/(?:\A|\/)lang\//', $file);
            $this->isScript = SecretPatterns::matches('/\.(?:blade\.php|vue|svelte|[cm]?[jt]sx?)\z/', $file);
            $this->isPhp = ! SecretPatterns::matches(self::OTHER_LANGUAGE, $file);
            $this->hasHashComments = SecretPatterns::matches(self::CONFIGURATION_FILE, $file) || ($this->isPhp && ! $this->isScript);
            $redacted = $this->maskKeyMaterial(array_map(fn (string $line): string => $this->text->redactAnywhere($line, $this->isPhp), $lines));

            if (SecretPatterns::matches(self::CONFIGURATION_FILE, $file)) {
                return array_map($this->redactConfigurationLine(...), $redacted);
            }

            return SecretPatterns::matches('/\.(?:blade\.php|vue)\z/', $file) ? $this->redactTemplate($redacted) : $this->redactCode($redacted);
        } catch (Throwable) {
            return array_fill_keys(array_keys($lines), TextRedactor::WITHHELD);
        } finally {
            // The messages read next belong to no file.
            $this->isConfigFile = $this->isTranslation = $this->isScript = false;
            $this->isPhp = $this->hasHashComments = true;
            $this->templateCode = [];
        }
    }

    /**
     * Patterns for the distinctive values the last redact() hid, to be hidden elsewhere as well.
     *
     * @return list<string>
     */
    public function hiddenValues(): array
    {
        return $this->hidden;
    }

    /**
     * Redact text that quotes code, such as a comment or a finding's excerpt.
     *
     * @throws RuntimeException when a pattern fails to run
     */
    public function redactExcerpt(string $text): string
    {
        if (strpbrk($text, '\'"') !== false && strpbrk($text, '=:(') !== false) {
            $text = $this->readText($text, true);
        }

        return $this->redactAround($text);
    }

    /**
     * Read the code inside a template's markup apart from the text around it, as it has quotes
     * of its own: api-key="{{ env("KEY", 'x') }}".
     *
     * @param  array<int, string>  $lines
     * @return array<int, string>
     */
    private function redactTemplate(array $lines): array
    {
        if (SecretPatterns::matches(self::STAND_IN_LIKE, implode("\n", $lines))) {
            return $this->redactCode($lines);
        }

        $source = implode(self::GLUE, $lines);

        foreach (self::TEMPLATE_CODE as $pattern) {
            $source = SecretPatterns::replace($pattern, function (array $match): string {
                [, $before, $start, $code, $end] = $match;
                $this->templateCode[] = [$start, $code, $end, false];

                return $before.'^'.strtr(sprintf('%08b', count($this->templateCode) - 1), '01', '!~').'^';
            }, $source);
        }

        // A part over several lines is a single one until it is put back.
        $redacted = $this->withTemplateCode(implode(self::GLUE, $this->redactCode(explode(self::GLUE, $source))));

        return array_combine(array_keys($lines), explode(self::GLUE, $redacted));
    }

    /**
     * Put the code of a template back in, once it is redacted.
     */
    private function withTemplateCode(string $source): string
    {
        return SecretPatterns::replace(self::STAND_IN, function (array $match): string {
            [$start, $code, $end, $isSecret] = $this->templateCode[$this->templateCodeNumber($match[0])];

            $isComment = str_ends_with($start, '--');

            // A comment over several lines is most often code that is not used.
            if (! $isComment || str_contains($code, self::GLUE)) {
                $code = $this->readText($code, false, self::GLUE, $isSecret && ! $isComment);
            }

            return $start.($isComment
                ? implode(self::GLUE, array_map(fn (string $line): string => $this->redactComment($line, false), explode(self::GLUE, $code)))
                : $this->withTemplateCode($code)).$end;
        }, $source);
    }

    /**
     * The text around the code of a template, which is noted to be the value of a secret.
     */
    private function withoutTemplateCode(string $value, bool $isSecret): string
    {
        return $this->templateCode === [] ? $value : SecretPatterns::replace(self::STAND_IN, function (array $match) use ($isSecret): string {
            $number = $this->templateCodeNumber($match[0]);

            if ($isSecret && isset($this->templateCode[$number])) {
                $this->templateCode[$number][3] = true;
            }

            return '';
        }, $value);
    }

    private function templateCodeNumber(string $standIn): int
    {
        return (int) bindec(strtr(trim($standIn, '^'), '!~', '01'));
    }

    /**
     * Redact text, apart from the code of a template in it where that would be hidden as well:
     * https://user:{{ $password }}@host.
     */
    private function redactAround(string $text): string
    {
        $redacted = $this->text->redact($text);

        if ($this->templateCode === []) {
            return $redacted;
        }

        $parts = SecretPatterns::split(self::STAND_IN, $text);
        $standIns = array_filter(SecretPatterns::split(self::STAND_IN, $redacted), static fn (int $index): bool => $index % 2 === 1, ARRAY_FILTER_USE_KEY);

        if (count($standIns) === intdiv(count($parts), 2)) {
            return $redacted;
        }

        foreach ($parts as $index => $part) {
            if ($index % 2 === 0) {
                $part = $index === 0 ? $part : SecretPatterns::replace('/\A:?+\K[^\s\/@:]++(?=@)/', static fn (): string => SecretPatterns::MASK, $part);
                $parts[$index] = $this->text->redact($part);
            }
        }

        return implode('', $parts);
    }

    /**
     * @param  array<int, string>  $lines
     * @return array<int, string>
     */
    private function redactCode(array $lines): array
    {
        $lines = array_map($this->redactBareValues(...), $lines);
        $comment = $this->commentLines($lines);
        $lines = array_replace($lines, array_map(fn (string $line): string => $this->redactComment($line, false), $comment));

        return array_replace($lines, $this->readCode(array_diff_key($lines, $comment)));
    }

    /**
     * The lines of block comments, including one the window opens inside of.
     *
     * @param  array<int, string>  $lines
     * @return array<int, string>
     */
    private function commentLines(array $lines): array
    {
        $comment = [];
        $leading = [];
        $isInside = false;

        foreach ($lines as $number => $line) {
            $opens = str_contains($line, '/*');

            // A line of Laravel's config comments starts with a "|", and so does one of a type.
            if ($isInside || SecretPatterns::matches('/\A\s*+(?:\*(?:\s|\z)|\/\*(?!.*\*\/))/s', $line)
                || (! $this->isScript && SecretPatterns::matches('/\A\s*+\|(?:\s++(?![$({\[])|\z)/', $line))) {
                $comment[$number] = $line;
                $isInside = ! str_contains($line, '*/') && ($isInside || $opens);
            }

            $leading[$number] = $line;

            // Not the one in a quoted '*/5 * * * *', nor in the expression /\s*,\s*/.
            if ($opens || SecretPatterns::matches('/\A(?:[^\'"\/]*\s)?\*++\/(?=\s|\z)/', $line)) {
                $comment += $opens ? [] : $leading;
                $leading = [];
            }
        }

        return $comment;
    }

    /**
     * Read the lines of a window, keeping track of the strings that go on over several of them.
     *
     * Whether the lines after one that leaves a string open are in that string or in code cannot
     * be known, as the window may itself open inside a string. They are read as code, unless the
     * string is a secret and what follows does not look like code.
     *
     * @param  array<int, string>  $lines
     * @return array<int, string>
     */
    private function readCode(array $lines): array
    {
        $tokens = $starts = $labels = $openers = [];
        $label = null;
        $isOpen = false;

        foreach ($lines as $number => $line) {
            $label = $label !== null && SecretPatterns::matches('/\A\s*+'.$label.'\b/', $line) ? null : $label;
            $labels[$number] = $label;
            [$lines[$number], $openers[$number]] = SecretPatterns::split('/(<<<[ \t]*+["\']?\w++["\']?\s*+)\z/', $line) + [1 => ''];
            $label = $openers[$number] === '' ? $label : trim($openers[$number], "<\"' \t\r\n");
            $isOpen = $isOpen || $this->leavesStringOpen($this->tokenize($line));
        }

        foreach ($lines as $number => $line) {
            $lines[$number] = $isOpen || $labels[$number] !== null ? $this->text->redactRecognisable($line, $labels[$number] !== null) : $line;
            $starts[$number] = count($tokens);
            array_push($tokens, ...$this->tokenizeLine($lines[$number]), ...[self::LINE_END]);
        }

        $scopes = [new SourceScope(SourceScope::BLOCK)];
        $quote = null;
        $isSecret = false;

        foreach ($lines as $number => $line) {
            if ($labels[$number] !== null && $isSecret) {
                $lines[$number] = $this->hide($line);

                continue;
            }

            [$text, $rest] = $quote === null ? ['', ''] : SecretPatterns::split('/(?<!\\\\)('.$quote.'.*)\z/s', $line) + [1 => ''];

            if ($quote !== null && ! SecretPatterns::matches(self::CODE_LINE, $text)) {
                $text = SecretPatterns::hasWordCharacter($text) ? $this->hide($text) : $text;
                $lines[$number] = $rest === '' ? $text : $text.$quote.$this->read($this->tokenize(substr($rest, 1)), 0, $scopes, false);
                $quote = $rest === '' ? $quote : $this->openSecret;

                continue;
            }

            $output = $this->read($tokens, $starts[$number], $scopes, false);

            if ($isOpen && strpbrk($line, '\'"`') === false && ! SecretPatterns::matches('/[$;{}()<>=,\[\]]|:(?:\s|\z)|::|->/', $line)) {
                $output = $this->text->redact($output, ! SecretPatterns::matches('/\A\s*+(?:abstract|class|enum|extends|final|implements|interface|namespace|readonly|trait|use)\b/', $line));
            }

            $lines[$number] = $output.$openers[$number];
            $isSecret = $openers[$number] === '' ? $isSecret : $scopes[count($scopes) - 1]->secret;
            $quote = $this->openSecret;
        }

        return $lines;
    }

    /**
     * Tokenise a line that may begin inside a string. It does when reading it as code leaves a
     * string open, while reading it as code from one of its quotes on, after which code goes on
     * as it does after a string, does not.
     *
     * @return list<array{int|null, string}>
     */
    private function tokenizeLine(string $line): array
    {
        $tokens = $this->tokenize($line);

        if (! $this->leavesStringOpen($tokens)) {
            return $tokens;
        }

        foreach (['"', "'", '`'] as $quote) {
            // Up to the first quote that is neither escaped nor in an interpolated expression.
            [$before, $rest] = SecretPatterns::split('/\A(?:[^\\\\{$'.$quote.']|\\\\.|\{\$[^{}]*+\}|\$\{[^{}]*+\}|[\\\\{$])*+\K('.$quote.'.*+)/s', $line) + [1 => ''];

            if (! SecretPatterns::matches('/\A'.$quote.'(?:\s*+(?:[;,)\].}?:]|=>|->|\z)'.($this->isScript ? '|\s++[\w:@.-]++=["\']|\s*+\/?>' : '').')/', $rest)) {
                continue;
            }

            $code = $this->tokenize(substr($rest, 1));

            if (! $this->leavesStringOpen($code)) {
                $text = $this->tokenize($before);

                // The quote is no token of its own here, so it opens nothing.
                return [...($this->leavesStringOpen($text) ? [[T_COMMENT, $before]] : $text), [T_WHITESPACE, $quote], ...$code];
            }
        }

        return $tokens;
    }

    /**
     * @param  list<array{int|null, string}>  $tokens
     */
    private function leavesStringOpen(array $tokens): bool
    {
        $quote = null;

        foreach ($tokens as [$id, $text]) {
            if ($quote === null && $id === T_ENCAPSED_AND_WHITESPACE) {
                return true;
            }

            if ($id === null && SecretPatterns::matches('/["`]\z/', $text)) {
                $quote = $quote === null ? $text : null;
            }
        }

        return $quote !== null;
    }

    private function redactBareValues(string $line): string
    {
        $line = SecretPatterns::replace(
            self::PASSWORD_FIELD,
            function (array $match): string {
                [$value, $end] = SecretPatterns::split('/(["\']\z)/', substr($match[2], 1)) + [1 => ''];

                return $match[1].$match[2][0].$this->hide($value).$end;
            },
            $line
        );

        $isConstant = str_contains($line, 'const ');

        $parts = SecretPatterns::split(self::BARE_VALUE, $line);
        $before = '';

        // Each match is followed by its name, its separator and its value.
        for ($index = 1; $index < count($parts); $index += 5) {
            [$whole, $name, $separator, $value, $after] = array_slice($parts, $index, 5);
            $before = substr($before.$parts[$index - 1], -250);
            $hasScheme = SecretPatterns::matches('/[a-z]/i', $separator);

            $isText = match (true) {
                $this->isScript => $hasScheme || $this->isTextInScript($before, $name, $separator, $after, $index + 5 === count($parts)),
                $separator === '=' => ! ($isConstant && SecretPatterns::matches('/\A[A-Z_]++\z/', $value)),
                default => true,
            };

            if ($isText && $separator !== '=') {
                $isText = ($hasScheme && trim($after) === '' && $index + 5 === count($parts))
                    || (strlen($value) >= 6 && SecretPatterns::mixesLettersAndDigits($value)
                        && ! SecretPatterns::matches('/\A[A-Z][A-Z0-9]*+(?:_[A-Z0-9]++)++\z|::|\w\.[a-z]/', $value));
            }

            $before .= $whole;
            $parts[$index] = $isText && SecretPatterns::isSecretName($name) && ! SecretPatterns::isHarmlessValue($value, $name)
                ? $name.$separator.$this->hide($value)
                : $whole;
            $parts[$index + 1] = $parts[$index + 2] = $parts[$index + 3] = '';
        }

        return implode('', $parts);
    }

    /**
     * Whether a "name=value" in a script or a view is text. What is not quoted there is code,
     * which holds no value itself, unless it stands in markup or in a line of settings.
     */
    private function isTextInScript(string $before, string $name, string $separator, string $after, bool $isLast): bool
    {
        if (SecretPatterns::matches('/\A<(?:\/|[a-z!])/i', $after) || SecretPatterns::matches('/(?:(?:\A|[\s>])<[a-z][\w:.-]*+\s[^<>]*|<[^<>]*[\w"\'\/]>[^<>=;{}]*)\z/i', $before)) {
            return true;
        }

        return $separator === '=' && trim($before) === '' && trim($after) === '' && $isLast
            && SecretPatterns::matches('/\A[A-Z][A-Z0-9_]*+\z/', $name);
    }

    private function redactConfigurationLine(string $line): string
    {
        $line = SecretPatterns::replace(self::CONFIGURATION_LINE, function (array $match): string {
            [$whole, $prefix, $name, $value] = $match;

            if (! SecretPatterns::isSecretVariable($name)) {
                return $whole;
            }

            $quote = $value[0] === '"' || $value[0] === "'" ? $value[0] : '';
            $pattern = $quote === '' ? '/(\s++#.*|,?\s*+)\z/s' : '/('.$quote.'[^'.$quote.']*+)\z/s';
            [$bare, $rest] = SecretPatterns::split($pattern, substr($value, strlen($quote))) + [1 => ''];

            return SecretPatterns::isHarmlessValue($bare, $name)
                ? $whole
                : $prefix.$quote.$this->hide($bare).$rest;
        }, $line);

        return $this->redactExcerpt($line);
    }

    /**
     * Hide the body of a private key, also when the window holds neither its first nor its
     * last line.
     *
     * @param  array<int, string>  $lines
     * @return array<int, string>
     */
    private function maskKeyMaterial(array $lines): array
    {
        $numbers = array_keys($lines);
        $isBody = [];
        $hide = [];
        $inside = false;

        foreach ($numbers as $index => $number) {
            $line = $lines[$number];
            $isBody[$index] = SecretPatterns::matches(self::BASE64_LINE, $line);

            if (str_contains($line, '-----END ')) {
                $inside = false;
            }

            $hide[$index] = $isBody[$index] && ($inside || SecretPatterns::matches('/[A-Za-z0-9+\/]{48}/', $line)
                && SecretPatterns::matches('/\d|\+/', $line) && SecretPatterns::matches('/[a-z]/', $line) && SecretPatterns::matches('/[A-Z]/', $line));

            if (SecretPatterns::matches('/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/', $line)) {
                $inside = true;
            }
        }

        // The short last line, and a window that opens in the middle of the key.
        foreach ($numbers as $index => $number) {
            $hide[$index] = $hide[$index] || ($isBody[$index] && ($hide[$index - 1] ?? false));
        }

        for ($index = count($numbers) - 1; $index >= 0; $index--) {
            $endsKey = isset($numbers[$index + 1]) && str_contains($lines[$numbers[$index + 1]], '-----END ');
            $hide[$index] = $hide[$index] || ($isBody[$index] && ($endsKey || ($hide[$index + 1] ?? false)));

            if ($hide[$index]) {
                $lines[$numbers[$index]] = SecretPatterns::replace(
                    self::BASE64_LINE,
                    static fn (array $match): string => $match[1].SecretPatterns::MASK.$match[3],
                    $lines[$numbers[$index]]
                );
            }
        }

        return $lines;
    }

    /**
     * @param  non-empty-string  $glue  What the lines are separated by.
     */
    private function readText(string $text, bool $isExcerpt, string $glue = "\n", bool $isSecret = false): string
    {
        $scopes = [new SourceScope($isSecret ? SourceScope::VALUES : SourceScope::BLOCK, $isSecret)];
        $lines = explode($glue, $text);

        foreach ($lines as $number => $line) {
            $lines[$number] = $this->read($this->tokenizeLine($line), 0, $scopes, $isExcerpt);
        }

        return implode($glue, $lines);
    }

    /**
     * Replace the literals that hold a secret in a line of tokens.
     *
     * @param  list<array{int|null, string}>  $tokens
     * @param  int  $start  The first token of the line, which ends at a line break or the last one.
     * @param  non-empty-list<SourceScope>  $scopes  The open brackets, carried between calls.
     * @param  bool  $isExcerpt  Whether the source is itself quoted text, whose comment marks
     *                           mean nothing.
     */
    private function read(array $tokens, int $start, array &$scopes, bool $isExcerpt): string
    {
        $output = '';
        // The open strings: the quote of each, or the number of brackets around code inside one.
        $quoted = [];
        $qualifier = '';
        $this->openSecret = null;
        $glued = '';

        for ($index = $start; isset($tokens[$index]) && $tokens[$index] !== self::LINE_END; $index++) {
            [$id, $text] = $tokens[$index];
            // A bracket, a quote or an operator is one only outside a string, where it has no id.
            $symbol = match ($id) {
                null => $text,
                T_ATTRIBUTE => '[',
                default => '',
            };
            $scope = $scopes[count($scopes) - 1];

            if ($id === T_WHITESPACE) {
                $output .= $text;
                $glued = '';

                continue;
            }

            if ($id === T_COMMENT || $id === T_DOC_COMMENT) {
                $output .= $this->redactComment($text, $isExcerpt);

                continue;
            }

            if ($id === T_INLINE_HTML) {
                $output .= $this->redactMarkup($text, $isExcerpt);

                continue;
            }

            // Inside an interpolated string, up to a "{$" that returns to code.
            if ($quoted !== [] && is_string($quoted[count($quoted) - 1])) {
                if ($symbol === $quoted[count($quoted) - 1]) {
                    array_pop($quoted);
                    $this->openSecret = null;
                    $scope->previous = 'literal';
                } elseif ($id === T_ENCAPSED_AND_WHITESPACE) {
                    $text = $this->redactFragment($text, $scope);
                } elseif ($id === T_CURLY_OPEN || $id === T_DOLLAR_OPEN_CURLY_BRACES) {
                    $scopes[] = new SourceScope(SourceScope::INDEX);
                    $quoted[] = count($scopes);
                }

                $output .= $text;

                continue;
            }

            if (in_array(ltrim($symbol, 'bB'), ['"', '`'], true)) {
                $quoted[] = ltrim($symbol, 'bB');
                $this->openSecret = $scope->secret ? ltrim($symbol, 'bB') : null;
                $output .= $text;

                continue;
            }

            if ($text !== '' && ($id === T_CONSTANT_ENCAPSED_STRING || $id === T_ENCAPSED_AND_WHITESPACE)) {
                $output .= $this->redactLiteral($text, $scope, $tokens, $index);

                continue;
            }

            if ($id === T_LNUMBER) {
                $output .= $scope->secret && ($scope->type !== SourceScope::CALL || $scope->strict) && strlen($text) >= 4
                    ? $this->hide($text)
                    : $text;
                $scope->previous = 'literal';

                continue;
            }

            // password: {{ $value }}, where no quotes are around the stand-in.
            if ($symbol === '^' && $this->templateCode !== []) {
                $standIn = SecretPatterns::split('/\A(\^[!~]{8,}+\^)/', implode('', array_column(array_slice($tokens, $index, 40), 1)))[1] ?? '';

                if ($standIn !== '') {
                    $this->withoutTemplateCode($standIn, $scope->secret);
                    $output .= $standIn;
                    // <input name="password" {{ $attribute }}="x">
                    $isName = ($tokens[$index - 1] ?? self::LINE_END)[0] === T_WHITESPACE && ($tokens[$index + strlen($standIn)] ?? null) === [null, '='];
                    $scope->name = $isName ? '' : $scope->name;
                    $index += strlen($standIn) - 1;
                    $scope->previous = 'close';
                    $scope->annotated = null;

                    continue;
                }
            }

            $output .= $text;

            // Nor does one before a directive, other than one that writes a value.
            if ($symbol === '@' && $this->endsStatement($scope) && trim($output) === '@' && SecretPatterns::matches('/\A(?!(?:js|json|entangle)\z)[a-z]/i', $tokens[$index + 1][1] ?? '')) {
                $this->nextEntry($scope);
            }

            if ($id === T_VARIABLE) {
                $scope->annotated = null;
                $scope->readsRequest = in_array($text, self::REQUEST, true);
                $scope->name = substr($text, 1);
                $scope->previous = 'variable';

                continue;
            }

            if ($id !== null && (ctype_alpha($text[0]) || $text[0] === '_' || ($text[0] === '\\' && strlen($text) > 1))) {
                $lower = strtolower($text);

                // A statement of a script may end without a semicolon.
                if ($this->endsStatement($scope) && trim($output) === $text) {
                    $this->nextEntry($scope);
                }

                if ($id === T_CONST || $id === T_CASE) {
                    $scope->declaresConstant = true;
                    // "case X:" ends in a colon that starts no value, unlike "in any case".
                    $scope->openTernaries += (int) ($id === T_CASE && $scope->previous !== 'name' && $this->nextToken($tokens, $index)[1] !== '(');
                    $scope->previous = 'other';
                } elseif (in_array($lower, self::CONTROL_KEYWORDS, true)) {
                    $scope->secret = $scope->secret && $id !== T_THROW;
                    $scope->expectsArms = $id === T_MATCH;
                    $scope->previous = 'other';
                } elseif ($scope->previous !== 'arrow' && in_array($lower, self::VALUE_KEYWORDS, true)) {
                    $scope->previous = 'close';
                } else {
                    $isMember = $scope->previous === 'arrow';

                    // Two words in a row are prose, which ends the value before them.
                    if ($isExcerpt && $scope->previous === 'name' && $glued === '' && strtolower($scope->name) !== 'new') {
                        $scope->secret = $scope->secret && $scope->type === SourceScope::CALL;
                    }

                    // <label>Token: <input name="x">
                    if ($scope->previous === 'name' && $glued === '') {
                        $scope->annotated = null;
                    }

                    if (! $isMember && $scope->previous !== 'qualifier') {
                        $scope->readsRequest = $lower === 'request';
                    }

                    $scope->name = $glued.$text;
                    $scope->previous = $isMember ? 'member' : 'name';
                }

                continue;
            }

            if ($text === '#') {
                $glued = '#';

                continue;
            }

            if ($symbol === '-' && $scope->previous === 'name') {
                // A hyphenated attribute or key, such as data-api-key.
                $glued = substr($scope->name, -64).'-';

                continue;
            }

            $glued = '';

            switch (true) {
                case $id === T_OBJECT_OPERATOR || $id === T_NULLSAFE_OBJECT_OPERATOR:
                    $scope->previous = 'arrow';

                    continue 2;

                case $id === T_DOUBLE_COLON:
                    $qualifier = $scope->name.'::';
                    $scope->previous = 'qualifier';

                    continue 2;

                case $id === T_COALESCE:
                    $scope->operand ??= $scope->name;
                    break;

                case $symbol === '=' || $id === T_DOUBLE_ARROW || $id === T_CONCAT_EQUAL || $id === T_COALESCE_EQUAL:
                    // $this->hasToken() => 'a message', in a match.
                    $scope->name = $scope->previous === 'called' ? '' : ($symbol === '=' ? $scope->annotated : null) ?? $scope->name;
                    $this->startValue($scope);

                    // 'key' names too much to hide it everywhere, but not in these two places.
                    if ($id === T_DOUBLE_ARROW && $scope->name === 'key') {
                        $scope->secret = $scope->holdsSecret || $this->precedesSecret($tokens, $index)
                            || ($this->isConfigFile && $this->nextToken($tokens, $index)[0] === T_CONSTANT_ENCAPSED_STRING
                                && SecretPatterns::mixesLettersAndDigits($this->nextToken($tokens, $index)[1]));
                    }
                    break;

                case $symbol === '.':
                    if (in_array($scope->previous, ['name', 'member', 'called'], true) && ($tokens[$index + 1][0] ?? null) === T_STRING) {
                        // document.querySelector('x')
                        $scope->previous = 'arrow';

                        continue 2;
                    }

                    $scope->completesSecret = $scope->previous === 'literal' && $this->opensSecret($scope->name);
                    break;

                case $symbol === '$' && ($tokens[$index + 1] ?? null) === [null, '(']:
                    // $('#password')
                    $scope->name = '$';
                    $scope->previous = 'name';

                    continue 2;

                case $symbol === '<' && ($tokens[$index + 1] ?? null) === [null, '/']:
                    // <b>Token: expired</b>
                    $scope->secret = $scope->inherited;
                    $scope->annotated = null;
                    break;

                case $symbol === '>' && $this->endsTag($tokens, $index, $scope->previous):
                    $scope->describesSecret = false;
                    $scope->secret = $scope->inherited;
                    // const token: Ref<'a'> = 'x'
                    $scope->annotated = $this->nextToken($tokens, $index) === [null, '='] ? $scope->annotated : null;
                    break;

                case $symbol === ':':
                    if (str_starts_with($scope->name, '#') && $scope->previous === 'name') {
                        // #password:focus
                    } elseif ($scope->openTernaries > 0 && ! $this->isKey($tokens, $index)) {
                        $scope->openTernaries--;
                        $scope->declaresConstant = false;
                    } elseif ($scope->previous === 'name' && $scope->type === SourceScope::CALL && $scope->secret) {
                        // env('DB_PASSWORD', default: 'x') names the parameter, not the value.
                    } elseif (in_array($scope->previous, ['name', 'literal'], true)) {
                        $this->startValue($scope);
                        // const apiKey: string = 'x'
                        $scope->annotated = $scope->secret && $scope->previous === 'name' && $tokens[$index - 1][0] !== T_WHITESPACE ? $scope->name : null;
                    }
                    break;

                case $symbol === '?' && ($tokens[$index + 1] ?? null) === [null, '.']:
                    // element?.getAttribute('x')
                    continue 2;

                case $symbol === '?':
                    // "Are you sure?</p>" asks rather than decides.
                    if ($scope->previous !== 'other' && ($tokens[$index + 1] ?? null) !== [null, '<']) {
                        $scope->openTernaries++;
                        $scope->endComparison();
                    }
                    break;

                case in_array($id, self::COMPARISONS, true):
                    $scope->beforeComparison ??= $scope->secret;
                    $scope->key = $scope->previous === 'close' || $scope->previous === 'called' ? $scope->operand ?? $scope->name : $scope->name;
                    $scope->secret = $this->isComparedName($scope->key, $scope->readsRequest);
                    break;

                case $id === T_BOOLEAN_AND || $id === T_BOOLEAN_OR:
                    $scope->endComparison();
                    break;

                case $symbol === ',':
                    $this->nextEntry($scope);
                    break;

                case $symbol === ';':
                    while (count($scopes) > 1 && $scopes[count($scopes) - 1]->type !== SourceScope::BLOCK) {
                        array_pop($scopes);
                    }

                    $this->nextEntry($scopes[count($scopes) - 1]);
                    break;

                case $symbol === '(' || $symbol === '[' || $symbol === '{':
                    // <Map apiKey={'x'}>
                    $isContainer = $symbol === '{' && ! $this->isPhp && ($tokens[$index - 1] ?? null) === [null, '='] && ! $this->isArrayKey($tokens, $index + 1);
                    $scopes[] = $isContainer ? new SourceScope(SourceScope::VALUES, $scope->secret) : $this->open($symbol, $scope, $qualifier);
                    break;

                case $symbol === ')' || $symbol === ']' || $symbol === '}':
                    if ($symbol === '}' && $quoted !== [] && count($scopes) <= $quoted[count($quoted) - 1]) {
                        array_pop($quoted);
                    }

                    $this->close($scopes, $symbol);

                    continue 2;
            }

            $scope->previous = 'other';
        }

        // Brackets inside a string that the line leaves open are not open on the next one.
        foreach (array_filter($quoted, 'is_int') as $depth) {
            $scopes = [$scopes[0], ...array_slice($scopes, 1, $depth - 2)];

            break;
        }

        return $output;
    }

    /**
     * token_get_all() is lenient without TOKEN_PARSE, so a fragment, and JavaScript, JSON or
     * Blade, still comes back whole.
     *
     * @return list<array{int|null, string}> The id, which a symbol has none of, and the text.
     */
    private function tokenize(string $line): array
    {
        $source = $line;

        // The apostrophe of a contraction opens no string. The bytes cannot occur in readable text.
        if (strpbrk($line, "\x01\x02\x03\x04\x05\x08") === false) {
            $source = SecretPatterns::replace("/(?<=[A-Za-z])'(?=(?:s|t|d|m|ll|re|ve)\b(?!'))/", static fn (): string => "\x01", $line);
            $source = $this->isScript
                ? SecretPatterns::replace(self::EXPRESSION, static fn (array $match): string => SecretPatterns::matches(self::GIVEN_TEXT, $match[0]) ? $match[0] : strtr($match[0], '\'"`', "\x01\x02\x03"), $source)
                : $source;
            // Elsewhere it ends a string that the line begins inside of.
            $source = $this->isScript || $this->isInMarkup ? $this->withoutLooseQuotes($source) : $source;
            $source = $this->hasHashComments && ! $this->isInMarkup ? $source : SecretPatterns::replace(self::HASH, static fn (array $match): string => "\x05", $source);
            $source = $this->isPhp
                ? ($this->isScript ? SecretPatterns::replace(self::ATTRIBUTE, static fn (array $match): string => strtr($match[0], '$', "\x04"), $source) : $source)
                : SecretPatterns::replace('/\$(?!\{)/', static fn (): string => "\x04", $source);
            // PHP reads "^=" as one operator, so a stand-in must not end in a "^" there.
            $source = $this->templateCode === [] ? $source : SecretPatterns::replace('/\^[!~]{8,}+\K\^/', static fn (): string => "\x08", $source);
        }

        $isChanged = $source !== $line;
        $tokens = [];

        foreach (array_slice(@token_get_all("<?php\n".$this->withoutStrayBrackets($source)), 1) as $token) {
            [$id, $text] = is_array($token) ? $token : [null, $token];
            $text = $isChanged ? strtr($text, "\x01\x02\x03\x04\x05\x08", '\'"`$#^') : $text;

            // A "$" of another language is a part of the name after it, unless it is one itself.
            if ($id === T_BAD_CHARACTER && $text === '$') {
                $tokens[] = [T_WHITESPACE, '$'];
            } elseif ($tokens !== [] && $id === null && $text === '(' && $tokens[count($tokens) - 1] === [T_WHITESPACE, '$']) {
                $tokens[count($tokens) - 1] = [null, '$'];
                $tokens[] = [null, '('];
            } else {
                $tokens[] = [$id, $text];
            }
        }

        return $tokens;
    }

    private function withoutLooseQuotes(string $line): string
    {
        if (strpbrk($line, '\'"`') === false) {
            return $line;
        }

        return SecretPatterns::replace(self::LOOSE_QUOTE, static function (array $match): string {
            if (($match['text'] ?? '') !== '') {
                return "\x01";
            }

            $node = $match['node'] ?? '';

            foreach (["'" => "\x01", '"' => "\x02", '`' => "\x03"] as $quote => $replacement) {
                $node = substr_count($node, $quote) % 2 === 1 ? str_replace($quote, $replacement, $node) : $node;
            }

            return substr($match[0], 0, strlen($match[0]) - strlen($node)).$node;
        }, $line);
    }

    /**
     * PHP chains an error for every bracket that closes nothing, at a cost that grows with the
     * square of their number, so a text full of them is not given to it.
     */
    private function withoutStrayBrackets(string $source): string
    {
        $closing = substr_count($source, ')') + substr_count($source, ']') + substr_count($source, '}');

        if ($closing <= self::MAX_STRAY_BRACKETS) {
            return $source;
        }

        $pairs = [')' => '(', ']' => '[', '}' => '{'];
        $open = [];
        $stray = 0;

        for ($offset = strcspn($source, '()[]{}'); $offset < strlen($source); $offset += 1 + strcspn($source, '()[]{}', $offset + 1)) {
            $bracket = $source[$offset];

            if (! isset($pairs[$bracket])) {
                $open[] = $bracket;
            } elseif (array_pop($open) !== $pairs[$bracket] && ++$stray > self::MAX_STRAY_BRACKETS) {
                throw new RuntimeException('Redaction failed: too many stray brackets');
            }
        }

        return $source;
    }

    /**
     * The markup after a closing tag. PHP reads it as one token, and a window may hold another
     * closing tag whose opening one it does not; the text after that one is read as text.
     */
    private function redactMarkup(string $text, bool $isExcerpt): string
    {
        if ($this->isInMarkup) {
            return $this->redactAround($text);
        }

        $this->isInMarkup = true;

        try {
            return $this->readText($text, $isExcerpt);
        } finally {
            $this->isInMarkup = false;
        }
    }

    /** Whether a line break ends what was read last, as it does in a script after a value. */
    private function endsStatement(SourceScope $scope): bool
    {
        return $this->isScript && $scope->type === SourceScope::BLOCK && ! in_array($scope->previous, ['other', 'arrow', 'qualifier'], true);
    }

    private function opensSecret(string $literal): bool
    {
        $parts = SecretPatterns::split(self::OPEN_ENDED, $literal);

        return SecretPatterns::isSecretName($parts[1] ?? '') || SecretPatterns::isSecretName($parts[2] ?? '');
    }

    /**
     * Whether one of the next entries of the same array is named as a secret.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private function precedesSecret(array $tokens, int $index): bool
    {
        $depth = 0;

        for ($next = $index + 1; $next <= $index + 60 && isset($tokens[$next]) && $depth >= 0; $next++) {
            [$id, $text] = $tokens[$next];
            $depth += $id !== null ? 0 : (int) in_array($text, ['(', '[', '{'], true) - (int) in_array($text, [')', ']', '}'], true);

            if ($depth === 0 && $id === T_CONSTANT_ENCAPSED_STRING && $this->nextToken($tokens, $next)[0] === T_DOUBLE_ARROW
                && SecretPatterns::matches('/secret["\']\z/i', $text)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  list<array{int|null, string}>  $tokens
     * @return array{int|null, string}
     */
    private function nextToken(array $tokens, int $index): array
    {
        do {
            $index++;
        } while (($tokens[$index][0] ?? null) === T_WHITESPACE);

        return $tokens[$index] ?? [null, ''];
    }

    /**
     * Whether a colon follows the name of an entry, such as "token: ", and not a part of a
     * ternary: the name is the first of its line or its entry, and no space is after it.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private function isKey(array $tokens, int $colon): bool
    {
        $index = $colon - 1;

        while (in_array($tokens[$index][0] ?? null, [T_STRING, T_CONSTANT_ENCAPSED_STRING], true) || ($tokens[$index] ?? null) === [null, '-']) {
            $index--;
        }

        if ($index === $colon - 1) {
            return false;
        }

        while (($tokens[$index][0] ?? null) === T_WHITESPACE && $tokens[$index] !== self::LINE_END) {
            $index--;
        }

        return ! isset($tokens[$index]) || $tokens[$index] === self::LINE_END
            || ($tokens[$index][0] === null && in_array($tokens[$index][1], ['{', '(', '[', ',', ';'], true));
    }

    /**
     * Whether a ">" ends a tag: <input name="password">, <Field secret="x" />.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private function endsTag(array $tokens, int $index, string $previous): bool
    {
        $before = $tokens[$index - 1] ?? null;

        return $before === [null, '/'] || $before === [null, '}'] || ($previous === 'literal' && $before !== null && $before[0] !== T_WHITESPACE);
    }

    /**
     * @param  list<array{int|null, string}>  $tokens
     */
    private function isArrayKey(array $tokens, int $index): bool
    {
        return ($tokens[$index][0] ?? null) === T_CONSTANT_ENCAPSED_STRING && $this->nextToken($tokens, $index) === [null, ':'];
    }

    private function isComparedName(string $name, bool $readsRequest): bool
    {
        return SecretPatterns::isSecretName($name) || ($readsRequest && SecretPatterns::matches('/(?:\A|[_-])key\z/i', $name));
    }

    private function startValue(SourceScope $scope): void
    {
        $scope->beforeComparison = null;
        $scope->key = $scope->name;
        $scope->strict = false;
        $scope->secret = $scope->isList || SecretPatterns::isSecretName($scope->name);
        $scope->namesList = SecretPatterns::isSecretList($scope->name);
        $scope->annotated = null;
        $scope->secret = $scope->secret || ($scope->describesSecret && $scope->name === 'value');
        $scope->holdsSecret = $scope->holdsSecret || SecretPatterns::matches('/secret\z/i', $scope->name);
    }

    private function nextEntry(SourceScope $scope): void
    {
        // curl_setopt($handle, CURLOPT_USERPWD, 'user:password')
        if ($scope->type === SourceScope::CALL && $scope->previous === 'name' && SecretPatterns::isSecretName($scope->name)) {
            $scope->firstLiteral ??= $scope->name;
        }

        $scope->beforeComparison = null;
        $scope->namesList = false;
        $scope->completesSecret = false;
        $scope->readsRequest = false;
        $scope->operand = $scope->annotated = null;
        $scope->openTernaries = 0;
        $scope->declaresConstant = false;
        $scope->name = '';
        $scope->argument++;
        $scope->secret = $scope->type === SourceScope::CALL ? $this->argumentIsSecret($scope) : $scope->inherited;
    }

    private function open(string $bracket, SourceScope $parent, string $qualifier): SourceScope
    {
        $follows = $parent->previous;
        $isSecret = $parent->secret || $parent->completesSecret;

        if ($bracket === '{') {
            $isArms = $parent->expectsArms && $parent->secret;
            $parent->expectsArms = false;

            return $isArms ? new SourceScope(SourceScope::VALUES, isList: true) : new SourceScope(SourceScope::BLOCK);
        }

        if ($bracket === '[') {
            $isIndex = in_array($follows, ['name', 'variable', 'member', 'close', 'called'], true);
            $isList = ! $isIndex && $parent->namesList;
            $scope = new SourceScope($isIndex ? SourceScope::INDEX : SourceScope::VALUES, $isList || (! $isIndex && $isSecret), isList: $isList);
        } elseif (! in_array($follows, ['name', 'member', 'variable'], true) || strtolower($parent->name) === 'array') {
            $scope = new SourceScope(SourceScope::VALUES, $isSecret);
        } else {
            $callee = strtolower(substr((string) strrchr('\\'.$parent->name, '\\'), 1));

            if ($qualifier !== '' && $follows !== 'member') {
                $qualified = strtolower(substr((string) strrchr('\\'.$qualifier, '\\'), 1)).$callee;
                $callee = in_array($qualified, self::LOOKUPS, true) || isset(self::SECRET_ARGUMENTS[$qualified]) ? $qualified : $callee;
            }

            $scope = new SourceScope(SourceScope::CALL, $isSecret, $callee, $follows === 'member');
            $scope->key = $parent->secret ? $parent->key : 'password';
            $scope->secret = $this->argumentIsSecret($scope);

            return $scope;
        }

        $scope->key = $parent->secret ? $parent->key : 'password';
        $scope->describesSecret = $parent->type === SourceScope::CALL && $parent->describesSecret;

        return $scope;
    }

    /**
     * @param  non-empty-list<SourceScope>  $scopes
     */
    private function close(array &$scopes, string $bracket): void
    {
        $closed = count($scopes) > 1 ? array_pop($scopes) : $scopes[0];
        $scope = $scopes[count($scopes) - 1];

        // $config['password'] and input('password') are named by the literal inside them, and
        // getPassword() by itself.
        if ($closed->firstLiteral !== null && ($closed->type === SourceScope::INDEX
            || ($closed->type === SourceScope::CALL && $this->isComparedName($closed->firstLiteral, $scope->readsRequest)))) {
            $scope->name = $closed->firstLiteral;
        }

        // ($request->token ?? '') and trim($request->token) are compared as what they hold.
        if ($closed->type === SourceScope::CALL ? in_array($closed->callee, self::WRAPPERS, true) : $bracket === ')') {
            $scope->operand = $closed->operand ?? $closed->name;
            $scope->readsRequest = $closed->readsRequest;
        } else {
            $scope->operand = null;
        }

        // updateOrCreate(['key' => 'mail_password'], ['value' => 'x'])
        $scope->describesSecret = $scope->describesSecret || ($scope->type === SourceScope::CALL && $closed->describesSecret);
        $scope->previous = $closed->type === SourceScope::CALL ? 'called' : 'close';
    }

    private function argumentIsSecret(SourceScope $call): bool
    {
        $call->strict = true;
        $positions = self::SECRET_ARGUMENTS[$call->callee] ?? null;

        if ($positions !== null && ($positions === [] || in_array($call->argument, $positions, true))) {
            return true;
        }

        if (SecretPatterns::matches('/\A(?:set|with|use)[a-z_]/', $call->callee) && SecretPatterns::isSecretName($call->callee)) {
            return true;
        }

        $call->strict = false;

        if ($call->isMethod && $call->argument === 0 && ! in_array($call->callee, self::LOOKUPS, true)
            && SecretPatterns::matches('/(?:password|token|secret|key)\z|\Aauth\z/', $call->callee)
            && SecretPatterns::isSecretName($call->callee) && ! SecretPatterns::matches('/\A(?:get|has|find|create|is|forget|remove|delete|make|validate|verify)/', $call->callee)) {
            $call->key = $call->callee;

            return true;
        }

        if ($call->argument > 0 && $call->firstLiteral !== null && ! in_array($call->callee, self::NAME_LISTS, true)
            && SecretPatterns::matches('/\A[\w.:-]++\z/', $call->firstLiteral)
            && (SecretPatterns::isSecretName($call->firstLiteral)
                && ! SecretPatterns::matches('/auth\z/i', $call->firstLiteral)
                || (in_array($call->callee, ['env', 'env::get', 'getenv', 'putenv', 'define'], true) && SecretPatterns::isSecretVariable($call->firstLiteral)))) {
            $call->key = $call->firstLiteral;

            return true;
        }

        if (! $call->inherited || in_array($call->callee, self::HELPERS, true) || str_ends_with($call->callee, '_path')) {
            return false;
        }

        // Under a secret name a function may be given the secret to wrap, while a method is
        // more often told which one to fetch.
        return (in_array($call->callee, self::LOOKUPS, true) && ($call->isMethod || $call->callee !== 'json')) || SecretPatterns::matches('/\A(?:get|read|find|fetch|load)./', $call->callee)
            ? $call->argument > (in_array($call->callee, ['arr::get', 'data_get'], true) ? 1 : 0)
            : ! $call->isMethod;
    }

    /**
     * @param  list<array{int|null, string}>  $tokens
     */
    private function redactLiteral(string $text, SourceScope $scope, array $tokens, int $index): string
    {
        $start = strspn($text, 'bB') + 1;
        $quote = $text[$start - 1] ?? '';

        $isClosed = strlen($text) > $start && str_ends_with($text, $quote);
        $value = substr($text, $start, $isClosed ? -1 : null);
        $isSecret = $this->nextToken($tokens, $index)[0] !== T_DOUBLE_ARROW && ($scope->secret || $scope->completesSecret || $this->isComparedWithSecret($tokens, $index));

        $bare = $this->withoutTemplateCode($value, $isSecret);

        if (($isSecret && ! $this->isHarmless($bare, $scope)) || SecretPatterns::looksLikePassword($bare)) {
            $redacted = $this->hide($value);
        } else {
            $redacted = $this->redactAround($value);
        }

        $this->openSecret = $isSecret && ! $isClosed ? $quote : null;
        $scope->name = substr($value, -100);
        $scope->previous = 'literal';

        // ['key' => 'smtp_password', 'value' => 'x']
        if ($scope->type === SourceScope::VALUES && in_array($scope->key, ['key', 'name'], true) && SecretPatterns::isSecretName($value)) {
            $scope->describesSecret = true;
        }

        if ($scope->argument === 0) {
            $scope->firstLiteral ??= $scope->name;
        }

        return substr($text, 0, $start).$redacted.($isClosed ? $quote : '');
    }

    private function isHarmless(string $value, SourceScope $scope): bool
    {
        if (SecretPatterns::matches('/\A(?:(?:bearer|basic|digest|token)\s*+|(?:md5|sha\d{1,3})[=:]|(?:\\\\[nrtvef0]|[^A-Za-z0-9\x80-\xFF])*+)\z/i', $value)) {
            return true;
        }

        if (SecretPatterns::matches('/auth(?:orization)?\z/i', $scope->key)) {
            $value = SecretPatterns::replace(self::SCHEME, static fn (): string => '', $value);
        }

        // enum Field { case Password = 'password'; } names the field rather than its value.
        if ($scope->declaresConstant) {
            $normalize = static fn (string $name): string => strtolower(str_replace(['_', '-', '.', ' '], '', $name));

            if (ctype_alpha($value) && str_contains($normalize($scope->key), $normalize($value)) || $normalize($value) === $normalize($scope->key)) {
                return true;
            }
        }

        return ! $scope->strict && ($this->isTranslation && ! SecretPatterns::matches('/\d/', $value) || SecretPatterns::isHarmlessValue($value, $scope->key));
    }

    /**
     * Whether the literal is the left side of a comparison with a secret: 'x' === $password.
     *
     * @param  list<array{int|null, string}>  $tokens
     */
    private function isComparedWithSecret(array $tokens, int $index): bool
    {
        $name = null;
        $readsRequest = false;

        for ($next = $index + 1; $next <= $index + 10 && isset($tokens[$next]); $next++) {
            [$id, $text] = $tokens[$next];

            if ($id === T_WHITESPACE) {
                continue;
            }

            if ($name === null) {
                if (! in_array($id, self::COMPARISONS, true)) {
                    return false;
                }

                $name = '';
            } elseif ($id === T_VARIABLE || $id === T_STRING) {
                $name = ltrim($text, '$');
                $readsRequest = $readsRequest || $name === 'request' || in_array($text, self::REQUEST, true);
            } elseif ($id === T_CONSTANT_ENCAPSED_STRING) {
                return SecretPatterns::isSecretName($name) || $this->isComparedName(trim($text, '\'"'), $readsRequest);
            } elseif ($id !== T_OBJECT_OPERATOR && $id !== T_NULLSAFE_OBJECT_OPERATOR && $id !== T_STRING_CAST && ($id !== null || ! in_array($text, ['(', '['], true))) {
                break;
            }
        }

        return $name !== null && $this->isComparedName($name, $readsRequest);
    }

    /**
     * A piece of an interpolated string or a heredoc.
     */
    private function redactFragment(string $text, SourceScope $scope): string
    {
        $value = SecretPatterns::replace(self::SCHEME, static fn (): string => '', $this->withoutTemplateCode($text, $scope->secret).' ');

        if ($scope->secret && SecretPatterns::hasWordCharacter($value)) {
            return $this->hide($text);
        }

        // "{$user}:hunter2@{$host}"
        $text = SecretPatterns::replace('/\A:[^\s\/@]++(?=@)/', static fn (): string => ':'.SecretPatterns::MASK, $text);

        return $this->redactAround($text);
    }

    private function redactComment(string $text, bool $isExcerpt): string
    {
        if ($isExcerpt) {
            return $this->redactAround($text);
        }

        $parts = SecretPatterns::split('/((?:\A|\n)[ \t]*+(?:\/\/++|#++|\/\*++|\*++(?!\/))?+[ \t]*+|\s*+\*\/\z)/', $text);

        foreach ($parts as $index => $part) {
            if ($index % 2 === 0 && $part !== '') {
                $part = SecretPatterns::replace(self::COMMENT_NOTE, function (array $match): string {
                    $value = ($match[3] ?? '') !== '' ? $match[3] : ($match[4] ?? '');

                    return (($match[3] ?? '') !== '' && SecretPatterns::matches('/\A(?:admin|root|login)/i', $match[1]))
                        || SecretPatterns::matches(self::COMMENT_WORD, $value) || SecretPatterns::isHarmlessValue($value, 'password') || SecretPatterns::isSecretName($value)
                        ? $match[0]
                        : $match[1].($match[2] ?? '').$this->hide($value);
                }, $part);
                $parts[$index] = SecretPatterns::replace(
                    self::COMMENT_VALUE,
                    fn (array $match): string => SecretPatterns::matches(self::COMMENT_WORD, $match[2])
                        || SecretPatterns::isHarmlessValue($match[2], 'password')
                        ? $match[0]
                        : $match[1].$this->hide($match[2]).$match[3],
                    $this->redactExcerpt($part)
                );
            }
        }

        $redacted = implode('', $parts);

        // A hidden part of a path must not end the comment it is in.
        return substr_count($redacted, '*/') > substr_count($text, '*/') ? str_replace(SecretPatterns::MASK.'/', SecretPatterns::MASK, $redacted) : $redacted;
    }

    /**
     * The mask for a value, keeping an authentication scheme in front of it.
     */
    private function hide(string $value): string
    {
        $secret = SecretPatterns::replace(self::SCHEME, static fn (): string => '', $value);
        $trimmed = trim($secret);

        if (strlen($trimmed) >= 6 && strlen($trimmed) <= 250 && SecretPatterns::mixesLettersAndDigits($trimmed)) {
            // A value made of separate words, such as step2_token, may name something else too,
            // so only a quoted one is taken to be the same.
            $isOneWord = ctype_alnum($trimmed) || SecretPatterns::looksLikePassword($trimmed);
            $pattern = preg_quote($trimmed, '/');
            $this->hidden[] = $isOneWord ? '/(?<![A-Za-z0-9_])'.$pattern.'(?![A-Za-z0-9_])/' : '/(?<=[\'"`])'.$pattern.'(?=[\'"`])/';
        }

        $parts = $this->templateCode === [] ? [$secret] : SecretPatterns::split(self::STAND_IN, $secret);

        foreach ($parts as $index => $part) {
            $parts[$index] = $index % 2 === 0 ? $this->text->mask($part) : $part;
        }

        return substr($value, 0, strlen($value) - strlen($secret)).implode('', $parts);
    }
}
