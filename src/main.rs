use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::net::Ipv6Addr;
use std::ops::Range;
use std::process::ExitCode;

/// 厳密な定義順（変更注意）:
/// gcp_service_account, email, ipv4, ipv6,
/// phone_number, postal_code, mac_address, uuid,
/// aws_arn, aws_access_key, github_token, jwt_token
const RAW_RULES: &[(&str, &str)] = &[
    (
        "gcp_service_account",
        r"\b[0-9a-z\-]{6,30}\@[0-9a-z\-]{2,}\.iam\.gserviceaccount\.com\b",
    ),
    ("email", r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
    (
        "ipv4",
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    ),
    (
        "ipv6",
        r"[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?:%[0-9a-zA-Z._%-]+)?",
    ),
    ("phone_number", r"\b0\d{1,4}-\d{1,4}-\d{3,4}\b"),
    ("postal_code", r"\b\d{3}-\d{4}\b"),
    (
        "mac_address",
        r"\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b",
    ),
    (
        "uuid",
        r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    ),
    (
        "aws_arn",
        r"arn:aws:[a-z0-9\-]+:[a-z0-9\-]*:[0-9]+:[^\s,;]+",
    ),
    (
        "aws_access_key",
        r"\b(?:AKIA|ASIA|AROA|AIPA|AIAC|AOHH|AMOG|AGPQ|APKA|AXIL|MOTL|MLKX|MGFK|MMKI|MTIF)[0-9A-Z]{16}\b",
    ),
    (
        "github_token",
        r"\b(?:gh[psour][0-9a-zA-Z_]{36,}|github_pat_[0-9a-zA-Z_]{22}_[0-9a-zA-Z_]{59})\b",
    ),
    (
        "jwt_token",
        r"\bBearer\s+eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b|\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{16,}\b",
    ),
];

const RULE_CATEGORIES: &[&str] = &[
    "GSA",
    "EMAIL",
    "IP",
    "IP",
    "PHONE",
    "POSTAL",
    "MAC",
    "UUID",
    "AWS_ARN",
    "AWS_KEY",
    "GITHUB_TOKEN",
    "JWT",
];
const NEW_RULE_DESCRIPTIONS: &[&str] = &["dictionary", "secret_assignment", "provider_api_key"];
const IPV6_RULE: usize = 3;
const DICTIONARY_HIT: usize = RAW_RULES.len();
const SECRET_HIT: usize = DICTIONARY_HIT + 1;
const PROVIDER_HIT: usize = SECRET_HIT + 1;

struct Mask {
    range: Range<usize>,
    category: &'static str,
}

struct Masker {
    dictionary: Option<Regex>,
    assignment: Regex,
    json_pair: Regex,
    provider: Regex,
    rules: Vec<Regex>,
}

impl Masker {
    fn new(dictionary: &str) -> Result<Self, regex::Error> {
        let mut terms: Vec<_> = dictionary
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .collect();
        terms.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        terms.dedup();
        let dictionary = if terms.is_empty() {
            None
        } else {
            let pattern = terms
                .into_iter()
                .map(regex::escape)
                .collect::<Vec<_>>()
                .join("|");
            Some(Regex::new(&pattern)?)
        };
        Ok(Self {
            dictionary,
            assignment: Regex::new(concat!(
                r"^[ \t]*(?:export[ \t]+)?(?P<key>[A-Za-z0-9_.-]+)[ \t]*=[ \t]*",
                r#"(?:"(?P<double>(?:\\.|[^"\\])*)"|'(?P<single>[^']*)'|(?P<bare>[^"'].*)|$)"#,
            ))
            .unwrap(),
            json_pair: Regex::new(
                r#""(?P<key>[A-Za-z0-9_.-]+)"[ \t]*:[ \t]*"(?P<value>(?:\\.|[^"\\])*)""#,
            )
            .unwrap(),
            provider: Regex::new(r"sk-|gsk_").unwrap(),
            rules: RAW_RULES
                .iter()
                .map(|(_, pattern)| Regex::new(pattern).unwrap())
                .collect(),
        })
    }

    fn mask<'a>(&self, line: &'a str, tokens: &mut Tokens, hits: &mut [u64]) -> Cow<'a, str> {
        let mut protected = Vec::new();
        if let Some(dictionary) = &self.dictionary {
            protected.extend(dictionary.find_iter(line).map(|found| Mask {
                range: found.range(),
                category: "TERM",
            }));
        }
        hits[DICTIONARY_HIT] += u64::from(!protected.is_empty());

        let secret_values = self.secret_values(line);
        let mut secrets = Vec::new();
        for value in secret_values {
            secrets.extend(gaps(value, &protected).map(|range| Mask {
                range,
                category: "SECRET",
            }));
        }
        hits[SECRET_HIT] += u64::from(!secrets.is_empty());
        protected.extend(secrets);
        protected.sort_unstable_by_key(|mask| mask.range.start);

        let mut providers = Vec::new();
        for range in gaps(0..line.len(), &protected) {
            let gap = &line[range.clone()];
            let mut covered_end = 0;
            for prefix in self.provider.find_iter(gap) {
                if prefix.start() < covered_end
                    || line[..range.start + prefix.start()].ends_with(char::is_alphanumeric)
                {
                    continue;
                }
                let suffix_len = gap.as_bytes()[prefix.end()..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                    .count();
                if suffix_len >= 20 {
                    covered_end = prefix.end() + suffix_len;
                    providers.push(Mask {
                        range: range.start + prefix.start()..range.start + covered_end,
                        category: "API_KEY",
                    });
                }
            }
        }
        hits[PROVIDER_HIT] += u64::from(!providers.is_empty());
        protected.extend(providers);
        protected.sort_unstable_by_key(|mask| mask.range.start);

        let mut legacy = Vec::new();
        let mut legacy_hits = [false; RAW_RULES.len()];
        for range in gaps(0..line.len(), &protected) {
            legacy.extend(
                self.legacy_masks(&line[range.clone()], &mut legacy_hits)
                    .into_iter()
                    .map(|mask| Mask {
                        range: range.start + mask.range.start..range.start + mask.range.end,
                        category: mask.category,
                    }),
            );
        }
        for (count, matched) in hits.iter_mut().zip(legacy_hits) {
            *count += u64::from(matched);
        }
        protected.extend(legacy);
        if protected.is_empty() {
            return Cow::Borrowed(line);
        }

        // Number the final spans in input order, regardless of detection priority.
        protected.sort_unstable_by_key(|mask| mask.range.start);
        let mut result = String::new();
        let mut cursor = 0;
        for mask in protected {
            result.push_str(&line[cursor..mask.range.start]);
            let token = tokens.get(mask.category, &line[mask.range.clone()]);
            result.push_str(&token);
            cursor = mask.range.end;
        }
        result.push_str(&line[cursor..]);
        Cow::Owned(result)
    }

    fn secret_values(&self, line: &str) -> Vec<Range<usize>> {
        if let Some(assignment) = self.assignment.captures(line)
            && is_secret_key(&assignment["key"])
        {
            return ["double", "single", "bare"]
                .into_iter()
                .filter_map(|name| assignment.name(name))
                .filter(|value| !value.is_empty())
                .map(|value| value.range())
                .collect();
        }
        self.json_pair
            .captures_iter(line)
            .filter(|pair| is_secret_key(&pair["key"]))
            .filter_map(|pair| pair.name("value"))
            .filter(|value| !value.is_empty())
            .map(|value| value.range())
            .collect()
    }

    fn legacy_masks(&self, text: &str, hits: &mut [bool]) -> Vec<Mask> {
        let ipv6: Vec<_> = self.rules[IPV6_RULE]
            .find_iter(text)
            .filter_map(|found| {
                let range = ipv6_range(found.as_str())?;
                Some(Mask {
                    range: found.start() + range.start..found.start() + range.end,
                    category: "IP",
                })
            })
            .collect();

        hits[IPV6_RULE] |= !ipv6.is_empty();
        let mut masks = self.apply_legacy_rules(text, &ipv6, hits);
        if ipv6.is_empty() {
            return masks;
        }

        // An IPv6 match can share characters with another rule, e.g. the
        // local part of an adjacent email. Keep any uncovered portion of
        // those original matches without letting them take the IPv6 span.
        let mut original_hits = [false; RAW_RULES.len()];
        let original_masks = self.apply_legacy_rules(text, &[], &mut original_hits);
        let mut remainder = Vec::new();
        for original in original_masks {
            // ARN deliberately observes earlier legacy substitutions rather
            // than the original text (including in the account field).
            if original.category == "AWS_ARN" {
                continue;
            }
            let first = ipv6.partition_point(|mask| mask.range.end <= original.range.start);
            if ipv6
                .get(first)
                .is_none_or(|mask| mask.range.start >= original.range.end)
            {
                continue;
            }
            let before = remainder.len();
            remainder.extend(gaps(original.range, &masks).map(|range| Mask {
                range,
                category: original.category,
            }));
            if remainder.len() > before {
                let index = RULE_CATEGORIES
                    .iter()
                    .position(|&category| category == original.category)
                    .unwrap();
                hits[index] = true;
            }
        }
        masks.extend(remainder);
        masks
    }

    fn apply_legacy_rules(&self, text: &str, ipv6: &[Mask], hits: &mut [bool]) -> Vec<Mask> {
        let mut current = Cow::Borrowed(text);
        let mut masks: Vec<Mask> = Vec::new();
        let mut current_ranges: Vec<Range<usize>> = Vec::new();
        // Reserve validated IPv6 before any legacy rule sees the dotted tail.
        let rule_order = std::iter::once(IPV6_RULE)
            .chain((0..self.rules.len()).filter(|&index| index != IPV6_RULE));
        for index in rule_order {
            let matches: Vec<_> = if index == IPV6_RULE {
                ipv6.iter().map(|mask| mask.range.clone()).collect()
            } else {
                self.rules[index]
                    .find_iter(&current)
                    .map(|found| found.range())
                    .collect()
            };
            if matches.is_empty() {
                continue;
            }
            hits[index] = true;

            // The v1 replacements participate in later v1 matches, e.g. an ARN
            // can consume an earlier IP placeholder in its resource name.
            let mut prior_original_end = 0;
            let mut prior_view_end = 0;
            let mut prior = masks.into_iter().zip(current_ranges).peekable();
            masks = Vec::new();
            for found in matches {
                while prior
                    .peek()
                    .is_some_and(|(_, span)| span.end <= found.start)
                {
                    let (mask, span) = prior.next().unwrap();
                    prior_original_end = mask.range.end;
                    prior_view_end = span.end;
                    masks.push(mask);
                }
                let start = found.start;
                let end = found.end;
                let original_start = if prior.peek().is_some_and(|(_, span)| span.start < start) {
                    prior.peek().unwrap().0.range.start
                } else {
                    prior_original_end + (start - prior_view_end)
                };
                let mut original_end = prior_original_end + (end - prior_view_end);
                while prior.peek().is_some_and(|(_, span)| span.start < end) {
                    let (mask, span) = prior.next().unwrap();
                    original_end = mask.range.end + end.saturating_sub(span.end);
                    prior_original_end = mask.range.end;
                    prior_view_end = span.end;
                }
                masks.push(Mask {
                    range: original_start..original_end,
                    category: RULE_CATEGORIES[index],
                });
            }
            masks.extend(prior.map(|(mask, _)| mask));

            let mut replaced = String::new();
            let mut cursor = 0;
            current_ranges = Vec::new();
            for mask in &masks {
                replaced.push_str(&text[cursor..mask.range.start]);
                let start = replaced.len();
                write!(&mut replaced, "[MASKED_{}]", mask.category).unwrap();
                current_ranges.push(start..replaced.len());
                cursor = mask.range.end;
            }
            replaced.push_str(&text[cursor..]);
            current = Cow::Owned(replaced);
        }
        masks
    }
}

fn ipv6_range(candidate: &str) -> Option<Range<usize>> {
    let body = candidate.split('%').next().unwrap();
    if body.parse::<Ipv6Addr>().is_ok() {
        return Some(0..candidate.len());
    }

    // Only edge punctuation can be removed. A valid address can start or
    // end with at most two colons, and cannot start or end with a dot.
    let is_punctuation = |ch| matches!(ch, ':' | '.');
    let first = body.len() - body.trim_start_matches(is_punctuation).len();
    if first == body.len() {
        let start = body.find("::")?;
        let end = start + 2;
        return Some(
            start..if end == body.len() {
                candidate.len()
            } else {
                end
            },
        );
    }
    let last = body.trim_end_matches(is_punctuation).len();
    let mut starts = first;
    while first - starts < 2 && starts > 0 && body.as_bytes()[starts - 1] == b':' {
        starts -= 1;
    }
    let mut ends = last;
    while ends - last < 2 && body.as_bytes().get(ends) == Some(&b':') {
        ends += 1;
    }

    let mut best: Option<Range<usize>> = None;
    for start in starts..=first {
        for end in (last..=ends).rev() {
            if best.as_ref().is_none_or(|range| end - start > range.len())
                && body[start..end].parse::<Ipv6Addr>().is_ok()
            {
                best = Some(start..end);
            }
        }
    }
    best.map(|range| {
        if body.len() == range.end {
            range.start..candidate.len()
        } else {
            range
        }
    })
}

fn gaps(range: Range<usize>, protected: &[Mask]) -> impl Iterator<Item = Range<usize>> {
    let mut start = range.start;
    let end = range.end;
    let first = protected.partition_point(|mask| mask.range.end <= start);
    protected[first..]
        .iter()
        .take_while(move |mask| mask.range.start < end)
        .map(move |mask| mask.range.clone())
        .chain(std::iter::once(end..end))
        .filter_map(move |mask| {
            let gap = start..mask.start;
            start = mask.end;
            (!gap.is_empty()).then_some(gap)
        })
}

fn is_secret_key(key: &str) -> bool {
    const SEGMENTS: &[&str] = &[
        "KEY",
        "APIKEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "AUTH",
        "CREDENTIAL",
        "PRIVATE",
    ];
    key.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|segment| {
            SEGMENTS
                .iter()
                .any(|name| name.eq_ignore_ascii_case(segment))
        })
}

#[derive(Default)]
struct Tokens {
    numbers: HashMap<&'static str, HashMap<String, usize>>,
    rows: Option<Vec<(String, String)>>,
}

impl Tokens {
    fn get(&mut self, category: &'static str, original: &str) -> String {
        let numbers = self.numbers.entry(category).or_default();
        let next = numbers.len() + 1;
        if let Some(number) = numbers.get(original) {
            return format!("[MASKED_{category}_{number}]");
        }
        numbers.insert(original.to_owned(), next);
        let token = format!("[MASKED_{category}_{next}]");
        if let Some(rows) = &mut self.rows {
            rows.push((token.clone(), original.to_owned()));
        }
        token
    }
}

/// 統計情報
struct Stats {
    total_lines: u64,
    masked_lines: u64,
    hit_count: Vec<u64>,
}

impl Stats {
    fn new(rules_len: usize) -> Self {
        Stats {
            total_lines: 0,
            masked_lines: 0,
            hit_count: vec![0u64; rules_len],
        }
    }
}

#[derive(Default)]
struct Options {
    output_file: Option<String>,
    dictionary_file: Option<String>,
    map_file: Option<String>,
    input_files: Vec<String>,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let destination = match arg.as_str() {
            "-o" => &mut options.output_file,
            "--dict" => &mut options.dictionary_file,
            "--map-out" => &mut options.map_file,
            "-h" | "--help" => continue,
            _ => {
                options.input_files.push(arg.clone());
                continue;
            }
        };
        let path = args
            .next()
            .ok_or_else(|| format!("{arg} の後にファイルパスが必要です"))?;
        *destination = Some(path.clone());
    }
    Ok(options)
}

fn write_mapping(path: &str, rows: &[(String, String)]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = io::BufWriter::new(options.open(path)?);
    eprintln!("警告: 対応表には個人情報・機密情報の原文が含まれます。ローカルで管理してください。");
    for (token, original) in rows {
        writeln!(file, "{token}\t{original}")?;
    }
    file.flush()
}

fn print_help() {
    println!("Personal Info Masker v{}", env!("CARGO_PKG_VERSION"));
    println!("  mask_tool [入力ファイル...] [-o <出力先>] [--dict <辞書>] [--map-out <対応表>]");
    println!("  入力ファイルを省略すると標準入力から読み込みます（UTF-8）。");
    println!("  -o         マスク済み出力をファイルに保存します。");
    println!("  --dict     UTF-8 の辞書を使用します（1行1語）。");
    println!("  --map-out  原文を含む対応表を新規ファイルに保存します。");
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args
        .first()
        .is_some_and(|arg| arg == "-h" || arg == "--help")
        || (args.is_empty() && io::stdin().is_terminal())
    {
        print_help();
        return ExitCode::SUCCESS;
    }
    let Options {
        output_file,
        dictionary_file,
        map_file,
        input_files,
    } = match parse_options(&args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("エラー: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(path) = &map_file {
        match fs::symlink_metadata(path) {
            Ok(_) => {
                eprintln!("エラー: 対応表の出力先 '{}' は既に存在します", path);
                return ExitCode::FAILURE;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!(
                    "エラー: 対応表の出力先 '{}' を確認できません: {}",
                    path, error
                );
                return ExitCode::FAILURE;
            }
        }
        if output_file.as_ref() == Some(path) {
            eprintln!("エラー: -o と --map-out には別の出力先を指定してください");
            return ExitCode::FAILURE;
        }
    }
    let dictionary = if let Some(path) = dictionary_file {
        match fs::read_to_string(&path) {
            Ok(dictionary) => dictionary,
            Err(error) => {
                eprintln!("エラー: 辞書 '{}' の読み込み失敗: {}", path, error);
                return ExitCode::FAILURE;
            }
        }
    } else {
        String::new()
    };
    let masker = match Masker::new(&dictionary) {
        Ok(masker) => masker,
        Err(error) => {
            eprintln!("エラー: 辞書パターンの作成失敗: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut tokens = Tokens {
        rows: map_file.as_ref().map(|_| Vec::new()),
        ..Tokens::default()
    };
    let mut stats = Stats::new(RAW_RULES.len() + NEW_RULE_DESCRIPTIONS.len());

    // 出力先オープン（ファイル失敗時は即中断）
    let mut out: Box<dyn Write> = match output_file {
        Some(path) => match std::fs::File::create(&path) {
            Ok(f) => Box::new(f),
            Err(e) => {
                eprintln!("エラー: ファイル作成失敗 '{}': {}", path, e);
                return ExitCode::FAILURE;
            }
        },
        None => Box::new(io::stdout()),
    };

    if !input_files.is_empty() {
        for file_path in &input_files {
            match std::fs::File::open(file_path) {
                Ok(f) => {
                    let reader = io::BufReader::new(f);
                    let mut line_num: u64 = 0;
                    for entry in reader.lines() {
                        line_num += 1;
                        match entry {
                            Ok(line) => {
                                let masked = masker.mask(&line, &mut tokens, &mut stats.hit_count);
                                if let Err(e) = writeln!(out, "{}", masked) {
                                    if e.kind() == io::ErrorKind::BrokenPipe {
                                        eprintln!(
                                            "警告: 出力先パイプが切断されました（{}行目まで出力済み）",
                                            stats.total_lines + 1
                                        );
                                        return ExitCode::SUCCESS;
                                    }
                                    eprintln!("エラー: 書き込み失敗 '{}': {}", file_path, e);
                                    return ExitCode::FAILURE;
                                }
                                if line != masked.as_ref() {
                                    stats.masked_lines += 1;
                                }
                                stats.total_lines += 1;
                            }
                            Err(_e) => {
                                eprintln!(
                                    "エラー: '{}' の{}行目に非UTF-8検出（{}行目まで出力済み）",
                                    file_path, line_num, stats.total_lines
                                );
                                eprintln!(
                                    "警告: 中断により不完全な出力です（失敗した成果物である可能性があります）"
                                );
                                drop(out);
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("エラー: ファイルオープン失敗 '{}': {}", file_path, e);
                    return ExitCode::FAILURE;
                }
            }
        }
    } else {
        // 入力ファイルなし → stdin を読む
        let stdin = io::stdin();
        let reader = stdin.lock();
        let mut line_num: u64 = 0;
        for entry in reader.lines() {
            line_num += 1;
            match entry {
                Ok(line) => {
                    let masked = masker.mask(&line, &mut tokens, &mut stats.hit_count);
                    if let Err(e) = writeln!(out, "{}", masked) {
                        if e.kind() == io::ErrorKind::BrokenPipe {
                            eprintln!(
                                "警告: 出力先パイプが切断されました（{}行目まで出力済み）",
                                stats.total_lines + 1
                            );
                            return ExitCode::SUCCESS;
                        }
                        eprintln!("エラー: stdout書き込み失敗: {}", e);
                        return ExitCode::FAILURE;
                    }
                    if line != masked.as_ref() {
                        stats.masked_lines += 1;
                    }
                    stats.total_lines += 1;
                }
                Err(_e) => {
                    eprintln!(
                        "エラー: <stdin> の{}行目に非UTF-8検出（{}行目まで出力済み）",
                        line_num, stats.total_lines
                    );
                    eprintln!(
                        "警告: 中断により不完全な出力です（失敗した成果物である可能性があります）"
                    );
                    drop(out);
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    if let Err(error) = out.flush() {
        eprintln!("エラー: 出力の書き込み失敗: {error}");
        return ExitCode::FAILURE;
    }
    if let (Some(path), Some(rows)) = (map_file, tokens.rows)
        && let Err(error) = write_mapping(&path, &rows)
    {
        eprintln!("エラー: 対応表 '{}' の書き込み失敗: {}", path, error);
        return ExitCode::FAILURE;
    }

    // 1件以上ヒットしたパターンを出力
    let hit_rules: Vec<String> = RAW_RULES
        .iter()
        .map(|(name, _)| name)
        .chain(NEW_RULE_DESCRIPTIONS.iter())
        .zip(&stats.hit_count)
        .filter(|(_, count)| **count > 0)
        .map(|(name, count)| format!("    {}: {}回", name, count))
        .collect();

    eprintln!(
        "処理完了: {}行中{}行をマスク化",
        stats.total_lines, stats.masked_lines
    );
    if !hit_rules.is_empty() {
        eprintln!("ヒットパターン内訳:");
        for r in hit_rules {
            eprintln!("{}", r);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phone_number_masking() {
        let masker = Masker::new("").unwrap();
        let mut tokens = Tokens::default();
        let mut hit_count = vec![0u64; RAW_RULES.len() + NEW_RULE_DESCRIPTIONS.len()];
        let result = masker.mask("電話番号は 090-1234-5678 です", &mut tokens, &mut hit_count);
        assert_eq!(result, "電話番号は [MASKED_PHONE_1] です");
    }

    #[test]
    fn test_gsa_before_email() {
        let masker = Masker::new("").unwrap();
        let mut tokens = Tokens::default();
        let mut hit_count = vec![0u64; RAW_RULES.len() + NEW_RULE_DESCRIPTIONS.len()];
        // GSA形式はemailルールより先にマッチすべき
        let result = masker.mask(
            "service-account@123456789.iam.gserviceaccount.com",
            &mut tokens,
            &mut hit_count,
        );
        assert_eq!(result, "[MASKED_GSA_1]");
    }

    #[test]
    fn test_github_token_masking() {
        let masker = Masker::new("").unwrap();
        let mut tokens = Tokens::default();
        let mut hit_count = vec![0u64; RAW_RULES.len() + NEW_RULE_DESCRIPTIONS.len()];
        let result = masker.mask("token: github_pat_aaaaaaaaaaaaaaaaaaaaaa_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", &mut tokens, &mut hit_count);
        assert!(result.contains("[MASKED_GITHUB_TOKEN_1]"));
    }

    #[test]
    fn test_args_parse_with_output_flag() {
        let args = ["-o", "/tmp/out.txt", "/tmp/in.txt"].map(str::to_owned);
        let options = parse_options(&args).unwrap();
        assert_eq!(options.output_file.as_deref(), Some("/tmp/out.txt"));
        assert_eq!(options.input_files, ["/tmp/in.txt"]);
    }

    #[test]
    fn test_non_utf8_detection() {
        // 非UTF-8バイト列入力でErrが返ることを確認
        let bad_bytes: Vec<u8> = vec![0x80, 0x81, 0xFF];
        let reader = std::io::Cursor::new(bad_bytes);
        let lines: Vec<_> = reader.lines().collect();
        assert!(!lines.is_empty());
        // 最初のエントリはErrであるべき
        assert!(lines[0].is_err());
    }
}

#[cfg(test)]
mod v2_tests {
    use super::*;

    fn mask_lines(dictionary: &str, lines: &[&str]) -> Vec<String> {
        let masker = Masker::new(dictionary).unwrap();
        let mut tokens = Tokens::default();
        let mut stats = Stats::new(RAW_RULES.len() + NEW_RULE_DESCRIPTIONS.len());
        lines
            .iter()
            .map(|line| {
                masker
                    .mask(line, &mut tokens, &mut stats.hit_count)
                    .into_owned()
            })
            .collect()
    }

    #[test]
    fn openai_assignment_takes_priority_over_provider() {
        assert_eq!(
            mask_lines("", &["OPENAI_API_KEY=sk-dummy01234567890123456789"]),
            ["OPENAI_API_KEY=[MASKED_SECRET_1]"]
        );
    }

    #[test]
    fn author_is_not_a_secret_key_segment() {
        assert_eq!(mask_lines("", &["AUTHOR=Tanaka"]), ["AUTHOR=Tanaka"]);
    }

    #[test]
    fn aws_secret_assignment() {
        assert_eq!(
            mask_lines(
                "",
                &["export AWS_SECRET_ACCESS_KEY = test secret # whole value"]
            ),
            ["export AWS_SECRET_ACCESS_KEY = [MASKED_SECRET_1]"]
        );
    }

    #[test]
    fn dotenv_quotes_are_preserved() {
        assert_eq!(
            mask_lines(
                "",
                &[r#"TOKEN="abc def" # trailing"#, "  public-key = 'abc def'"]
            ),
            [
                r#"TOKEN="[MASKED_SECRET_1]" # trailing"#,
                "  public-key = '[MASKED_SECRET_1]'"
            ]
        );
    }

    #[test]
    fn empty_assignment_does_not_consume_number() {
        assert_eq!(
            mask_lines("", &["KEY=", "KEY=   ", r#"KEY="""#, "KEY=''", "KEY=abc"]),
            [
                "KEY=",
                "KEY=   ",
                r#"KEY="""#,
                "KEY=''",
                "KEY=[MASKED_SECRET_1]"
            ]
        );
    }

    #[test]
    fn json_secret_assignment() {
        assert_eq!(
            mask_lines(
                "",
                &[r#"{"api_key": "xyz", "author":"Tanaka", "service.auth": "a\"b", "private":""}"#]
            ),
            [
                r#"{"api_key": "[MASKED_SECRET_1]", "author":"Tanaka", "service.auth": "[MASKED_SECRET_2]", "private":""}"#
            ]
        );
    }

    #[test]
    fn provider_prefix_length_and_left_boundary() {
        assert_eq!(
            mask_lines(
                "",
                &[
                    "gsk_01234567890123456789 disk-01234567890123456789",
                    r#"k="sk-proj-01234567890123456789" sk-0123456789012345678 ésk-01234567890123456789"#,
                    "k=sk-01234567890123456789 -gsk_01234567890123456789",
                ]
            ),
            [
                "[MASKED_API_KEY_1] disk-01234567890123456789",
                r#"k="[MASKED_API_KEY_2]" sk-0123456789012345678 ésk-01234567890123456789"#,
                "k=[MASKED_API_KEY_3] -[MASKED_API_KEY_1]",
            ]
        );
    }

    #[test]
    fn provider_masks_a_full_key_with_a_uuid_shaped_suffix() {
        assert_eq!(
            mask_lines("", &["sk-12345678-abcd-abcd-abcd-0123456789ab"]),
            ["[MASKED_API_KEY_1]"]
        );
        assert_eq!(
            mask_lines("di", &["disk-01234567890123456789"]),
            ["[MASKED_TERM_1]sk-01234567890123456789"]
        );
    }

    #[test]
    fn dictionary_is_longest_literal_and_case_sensitive() {
        assert_eq!(
            mask_lines(
                "# 無視\nABC\n株式会社ABC\n\nA+B\n",
                &["株式会社ABC ABC", "株式会社ABC A+B AAAB abc"]
            ),
            [
                "[MASKED_TERM_1] [MASKED_TERM_2]",
                "[MASKED_TERM_1] [MASKED_TERM_3] AAAB abc"
            ]
        );
    }

    #[test]
    fn dictionary_precedes_secret_and_legacy_matches() {
        assert_eq!(
            mask_lines(
                "example@example.test\n株式会社ABC",
                &[
                    "example@example.test",
                    "TOKEN=hello株式会社ABCworld",
                    "TOKEN=株式会社ABC",
                    "KEY=hello",
                ]
            ),
            [
                "[MASKED_TERM_1]",
                "TOKEN=[MASKED_SECRET_1][MASKED_TERM_2][MASKED_SECRET_2]",
                "TOKEN=[MASKED_TERM_2]",
                "KEY=[MASKED_SECRET_1]"
            ]
        );
    }

    #[test]
    fn email_tokens_repeat_and_follow_input_order() {
        assert_eq!(
            mask_lines(
                "",
                &[
                    "a@example.test a@example.test",
                    "a@example.test b@example.test"
                ]
            ),
            [
                "[MASKED_EMAIL_1] [MASKED_EMAIL_1]",
                "[MASKED_EMAIL_1] [MASKED_EMAIL_2]"
            ]
        );
    }

    #[test]
    fn ipv4_and_ipv6_share_numbering_in_input_order() {
        assert_eq!(
            mask_lines(
                "",
                &[
                    "2001:0db8:0000:0000:0000:0000:0000:0008 198.51.100.23",
                    "198.51.100.23 2001:0db8:0000:0000:0000:0000:0000:0008"
                ]
            ),
            ["[MASKED_IP_1] [MASKED_IP_2]", "[MASKED_IP_2] [MASKED_IP_1]"]
        );
    }

    #[test]
    fn legacy_order_matches_v1_including_overlaps() {
        let rules: Vec<_> = RAW_RULES
            .iter()
            .map(|(name, pattern)| {
                let pattern = if *name == "ipv6" {
                    r"\b(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|:((?::[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(?:[0-9a-fA-F]{1,4}:){0,4}%[0-9a-zA-Z]+|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|(?:2[0-4]|1?\d)?\d)\.){3}(?:25[0-5]|(?:2[0-4]|1?\d)?\d)|(?:[0-9a-fA-F]{1,4}:){1,4}:(?:(?:25[0-5]|(?:2[0-4]|1?\d)?\d)\.){3}(?:25[0-5]|(?:2[0-4]|1?\d)?\d))\b"
                } else {
                    pattern
                };
                Regex::new(pattern).unwrap()
            })
            .collect();
        let numbered = Regex::new(r"_(?:[0-9]+)\]").unwrap();
        let lines = [
            "090-123-4567 123-4567 service-account@123456789.iam.gserviceaccount.com a@example.test",
            "arn:aws:iam::123:user/198.51.100.23, 198.51.100.23",
            "x a@b.test arn:aws:iam::123:user/123-4567 xyz 123-4567",
            "x 1.1.1.1 immediately 123-4567 and 2001:0db8:0000:0000:0000:0000:0000:0008",
            "012-345-6789 x@example.test 00-11-22-33-44-55 12345678-1234-abcd-1234-0123456789ab",
        ];
        let outputs = mask_lines("", &lines);
        assert_eq!(
            outputs[0],
            "[MASKED_PHONE_1] [MASKED_POSTAL_1] [MASKED_GSA_1] [MASKED_EMAIL_1]"
        );
        for (line, output) in lines.into_iter().zip(outputs) {
            let v1_output = rules.iter().zip(RULE_CATEGORIES).fold(
                line.to_owned(),
                |text, (regex, category)| {
                    regex
                        .replace_all(&text, format!("[MASKED_{category}]"))
                        .into_owned()
                },
            );
            assert_eq!(numbered.replace_all(&output, "]"), v1_output);
        }
    }
}
