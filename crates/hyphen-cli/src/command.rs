//! Parsing of the lines typed in the interactive loop.

use std::net::SocketAddr;

use hyphen_core::discovery::DiscoveredPeer;
use hyphen_core::identity::DeviceId;
use hyphen_core::node::MemberStatus;
use hyphen_core::pairing::PairingCode;

#[derive(Debug, PartialEq)]
pub enum Command {
    Add,
    /// `target` is a 1-based index into the last `nearby` list, or an `ip:port`.
    /// `code` holds exactly six ASCII digits.
    Join {
        target: String,
        code: String,
    },
    Nearby,
    Peers,
    Connect(SocketAddr),
    Revoke(String),
    Leave,
    /// Asks for confirmation (see [`is_confirmation`]) before acting.
    ResetIdentity,
    Pause,
    Resume,
    Help,
    Quit,
}

/// Parses one input line. The command word is case-insensitive; the error is a
/// short French message meant to be shown to the user.
pub fn parse_command(line: &str) -> Result<Command, String> {
    let mut tokens = line.split_whitespace();
    let Some(word) = tokens.next() else {
        return Err("Commande vide. Tapez `help` pour la liste des commandes.".to_string());
    };
    let word = word.to_lowercase();
    let args: Vec<&str> = tokens.collect();
    let no_args = |command: Command| {
        if args.is_empty() {
            Ok(command)
        } else {
            Err(format!("La commande `{word}` ne prend pas d'argument."))
        }
    };
    match word.as_str() {
        "add" => no_args(Command::Add),
        "nearby" => no_args(Command::Nearby),
        "peers" => no_args(Command::Peers),
        "leave" => no_args(Command::Leave),
        "reset-identity" => no_args(Command::ResetIdentity),
        "pause" => no_args(Command::Pause),
        "resume" => no_args(Command::Resume),
        "help" => no_args(Command::Help),
        "quit" => no_args(Command::Quit),
        "join" => {
            // The code is the raw rest of the line, so a tab or a double space inside
            // it is refused instead of being swallowed by the tokenizer.
            let after_word = line.trim_start()[word.len()..].trim_start();
            let (target, code_raw) = after_word
                .split_once(char::is_whitespace)
                .map(|(t, c)| (t, c.trim()))
                .filter(|(_, c)| !c.is_empty())
                .ok_or_else(|| "Usage : join <n° ou ip:port> <code à 6 chiffres>".to_string())?;
            let code = PairingCode::parse(code_raw).ok_or_else(|| {
                "Le code doit comporter exactement 6 chiffres (groupés au besoin par un espace \
                 ou un tiret : 123 456)."
                    .to_string()
            })?;
            Ok(Command::Join {
                target: target.to_string(),
                code: code.as_str().to_string(),
            })
        }
        "connect" => match args.as_slice() {
            [addr] => addr
                .parse()
                .map(Command::Connect)
                .map_err(|_| format!("Adresse invalide : `{addr}` (attendu : ip:port).")),
            _ => Err("Usage : connect <ip:port>".to_string()),
        },
        "revoke" => match args.as_slice() {
            [prefix] => Ok(Command::Revoke((*prefix).to_string())),
            _ => Err("Usage : revoke <début d'identifiant>".to_string()),
        },
        other => Err(format!(
            "Commande inconnue : `{other}`. Tapez `help` pour la liste des commandes."
        )),
    }
}

/// The answer that confirms a destructive command: `oui` (case and surrounding
/// spaces ignored). Anything else cancels.
pub fn is_confirmation(line: &str) -> bool {
    line.trim().eq_ignore_ascii_case("oui")
}

/// Resolves the `<n° ou ip:port>` of `join`: an `ip:port` is used as is; a number
/// is the 1-based index into the list of the last `nearby` (first address of the peer).
pub fn resolve_join_target(target: &str, nearby: &[DiscoveredPeer]) -> Result<SocketAddr, String> {
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let Ok(n) = target.parse::<usize>() else {
        return Err(format!(
            "Cible invalide : `{target}` (attendu : un numéro de `nearby` ou ip:port)."
        ));
    };
    if nearby.is_empty() {
        return Err("Aucune liste de machines : lancez d'abord `nearby`.".to_string());
    }
    let peer = n
        .checked_sub(1)
        .and_then(|i| nearby.get(i))
        .ok_or_else(|| format!("Numéro {n} hors liste (1 à {}).", nearby.len()))?;
    peer.addrs
        .first()
        .copied()
        .ok_or_else(|| format!("La machine {} n'a pas d'adresse connue.", peer.name))
}

/// Resolves the identifier prefix of `revoke` against the members other than ourselves.
/// Matching is case-insensitive on the full hexadecimal id; an empty or ambiguous
/// prefix is refused with a message listing the candidates.
pub fn resolve_revoke(prefix: &str, members: &[MemberStatus]) -> Result<DeviceId, String> {
    let prefix = prefix.trim().to_lowercase();
    if prefix.is_empty() {
        return Err("Indiquez le début de l'identifiant de la machine (voir `peers`).".to_string());
    }
    let matches: Vec<&MemberStatus> = members
        .iter()
        .filter(|m| !m.is_self && m.info.id.to_hex().starts_with(&prefix))
        .collect();
    match matches.as_slice() {
        [] => Err(format!(
            "Aucune machine du groupe ne correspond à `{prefix}` (voir `peers`)."
        )),
        [one] => Ok(one.info.id),
        many => {
            let list = many
                .iter()
                .map(|m| format!("{} ({})", m.info.id.short(), m.info.name))
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!("Début d'identifiant ambigu, précisez-le : {list}."))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyphen_core::membership::MemberInfo;

    fn peer(name: &str, addrs: &[&str]) -> DiscoveredPeer {
        DiscoveredPeer {
            id: DeviceId([1; 32]),
            name: name.into(),
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        }
    }

    fn member(first: u8, second: u8, is_self: bool) -> MemberStatus {
        let mut id = [0u8; 32];
        id[0] = first;
        id[1] = second;
        MemberStatus {
            info: MemberInfo {
                id: DeviceId(id),
                name: format!("pc-{first:02x}{second:02x}"),
                introduced_by: None,
                introducer_revoked: false,
            },
            connected: false,
            is_self,
            paused: false,
            unapproved: false,
        }
    }

    #[test]
    fn join_target_is_an_address_or_a_nearby_index() {
        let nearby = [
            peer("a", &["10.0.0.1:47600", "10.0.0.2:47600"]),
            peer("b", &[]),
        ];
        assert_eq!(
            resolve_join_target("192.168.1.20:47600", &[]),
            Ok("192.168.1.20:47600".parse().unwrap())
        );
        assert_eq!(
            resolve_join_target("1", &nearby),
            Ok("10.0.0.1:47600".parse().unwrap())
        );
        assert!(resolve_join_target("2", &nearby).is_err(), "no address");
        assert!(resolve_join_target("0", &nearby).is_err());
        assert!(resolve_join_target("3", &nearby).is_err());
        assert!(resolve_join_target("1", &[]).is_err(), "nearby not run");
        assert!(resolve_join_target("abc", &nearby).is_err());
    }

    #[test]
    fn revoke_prefix_must_be_unique_and_never_matches_self() {
        let members = [
            member(0xab, 0x12, true),
            member(0xab, 0x34, false),
            member(0xcd, 0x56, false),
        ];
        assert_eq!(
            resolve_revoke("CD", &members),
            Ok(members[2].info.id),
            "case-insensitive"
        );
        assert_eq!(resolve_revoke("ab3", &members), Ok(members[1].info.id));
        let empty = resolve_revoke("", &members).unwrap_err();
        assert!(empty.contains("identifiant"));
        assert!(
            resolve_revoke("ab12", &members).is_err(),
            "self is excluded"
        );
        assert!(resolve_revoke("ff", &members).is_err());
        let both = [member(0xab, 0x12, false), member(0xab, 0x34, false)];
        let msg = resolve_revoke("ab", &both).unwrap_err();
        assert!(
            msg.contains("ab120000") && msg.contains("ab340000"),
            "{msg}"
        );
    }

    #[test]
    fn parses_commands() {
        assert_eq!(parse_command("add"), Ok(Command::Add));
        assert_eq!(parse_command("  PEERS "), Ok(Command::Peers));
        assert_eq!(
            parse_command("join 2 123 456"),
            Ok(Command::Join {
                target: "2".into(),
                code: "123456".into()
            })
        );
        assert_eq!(
            parse_command("join 2 123-456"),
            Ok(Command::Join {
                target: "2".into(),
                code: "123456".into()
            })
        );
        assert_eq!(
            parse_command("join 192.168.1.20:47600 123456"),
            Ok(Command::Join {
                target: "192.168.1.20:47600".into(),
                code: "123456".into()
            })
        );
        assert_eq!(
            parse_command("connect 192.168.1.20:47600"),
            Ok(Command::Connect("192.168.1.20:47600".parse().unwrap()))
        );
        assert_eq!(
            parse_command("revoke ab12"),
            Ok(Command::Revoke("ab12".into()))
        );
    }

    #[test]
    fn reset_identity_needs_an_explicit_oui() {
        assert_eq!(parse_command("reset-identity"), Ok(Command::ResetIdentity));
        assert!(parse_command("reset-identity now").is_err());
        assert!(is_confirmation("oui"));
        assert!(is_confirmation("  OUI "));
        for no in ["", "o", "non", "yes", "oui oui"] {
            assert!(!is_confirmation(no), "{no:?}");
        }
    }

    #[test]
    fn rejects_bad_input_with_a_message() {
        assert!(parse_command("join 2").is_err());
        assert!(parse_command("join 2 12345").is_err());
        assert!(parse_command("join 2 12a456").is_err());
        assert!(parse_command("join 2 123\t456").is_err());
        assert!(parse_command("join 2 123  456").is_err());
        assert!(parse_command("connect nope").is_err());
        assert!(parse_command("frobnicate").is_err());
        assert!(parse_command("").is_err());
    }
}
