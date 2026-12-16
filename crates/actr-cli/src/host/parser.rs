//! Compose only the command branches installed by the embedding process.
use super::{Capability, Command};
use clap::{
    Arg, ArgMatches, Command as Cli, Error, builder::NonEmptyStringValueParser, value_parser,
};
use std::{ffi::OsString, path::PathBuf};
use uuid::Uuid;

fn group(name: &'static str) -> Cli {
    Cli::new(name)
        .subcommand_required(true)
        .arg_required_else_help(true)
}

fn path(name: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

fn operation(name: &'static str, names: &[&'static str]) -> Cli {
    Cli::new(name).arg(
        Arg::new("values")
            .value_names(names.iter().copied())
            .num_args(names.len())
            .required(true)
            .value_parser(NonEmptyStringValueParser::new()),
    )
}

fn runtime_actions() -> Cli {
    group("runtime")
        .subcommand(operation("status", &["ROOT"]))
        .subcommand(operation("process", &["ROOT", "PID"]))
        .subcommand(operation("recover", &["ROOT"]))
        .subcommand(operation(
            "download",
            &["ROOT", "ORIGIN", "CA", "DESTINATION"],
        ))
        .subcommand(operation("stage", &["ROOT", "BUNDLE"]))
        .subcommand(operation("activate", &["ROOT", "MANIFEST_SHA256"]))
}

fn operator_actions() -> [Cli; 8] {
    [
        group("evidence")
            .subcommand(operation(
                "inspect",
                &["CONTEXT", "REFERENCE", "PROFILE", "FRAME_SHA256"],
            ))
            .subcommand(operation(
                "verify",
                &["CONTEXT", "REFERENCE", "PROFILE", "FRAME_SHA256", "CONFIG"],
            ))
            .subcommand(operation("audit", &["OPERATOR_PUB_HEX", "DEPLOYMENT_DIR"])),
        operation("approve", &["DOCUMENT", "KEY", "FOLDER"]),
        operation("policy", &["WORKLOAD"]),
        operation("profile", &["REFERENCE"]),
        operation("check-spool", &["ROOT", "POLICY"]),
        operation("sign-deployment", &["DOCUMENT", "KEY", "RELEASE", "OUTPUT"]),
        operation("inventory", &["ROOT"]),
        operation("recover", &["ROOT", "LEASE"]),
    ]
}

fn grammar(capabilities: &[Capability]) -> Cli {
    let mut root = group("actr").subcommand(
        Cli::new("version")
            .long_flag("version")
            .about("Show the runtime version"),
    );
    if capabilities.contains(&Capability::Agent) {
        root = root.subcommand(
            group("asp-agent").subcommand(Cli::new("run").arg(path("root")).arg(path("config"))),
        );
    }
    if capabilities.contains(&Capability::ManagedRelay) {
        root = root.subcommand(
            group("oci").subcommand(
                Cli::new("managed-relay")
                    .arg(path("directory"))
                    .arg(path("ipc"))
                    .arg(
                        Arg::new("guest-uid")
                            .long("guest-uid")
                            .required(true)
                            .value_parser(value_parser!(u32)),
                    )
                    .arg(path("deployment")),
            ),
        );
    }
    let mut confidential = group("confidential");
    if capabilities.contains(&Capability::Broker) {
        confidential = confidential.subcommand(
            Cli::new("broker").arg(path("root")).arg(
                Arg::new("service")
                    .long("service")
                    .required(true)
                    .value_parser(value_parser!(Uuid)),
            ),
        );
    }
    if capabilities.contains(&Capability::Workload) {
        confidential = confidential.subcommand(
            Cli::new("workload")
                .arg(path("root"))
                .arg(path("deployment")),
        );
    }
    if capabilities.contains(&Capability::Operator) {
        confidential = confidential.subcommands(operator_actions());
    }
    if capabilities.contains(&Capability::RuntimeManager) {
        confidential = confidential.subcommand(runtime_actions());
    }
    if confidential.has_subcommands() {
        root = root.subcommand(confidential);
    }
    root
}

fn operator_command(name: &str, args: &ArgMatches) -> Command {
    let mut words = vec![name.to_owned()];
    let fields = if let Some((action, fields)) = args.subcommand() {
        words.push(action.to_owned());
        fields
    } else {
        args
    };
    words.extend(
        fields
            .get_many::<String>("values")
            .unwrap_or_default()
            .cloned(),
    );
    Command::Operator(words)
}

pub(super) fn parse<I, T>(capabilities: &[Capability], args: I) -> Result<Command, Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let parsed = grammar(capabilities).try_get_matches_from(args)?;
    let (group, args) = parsed.subcommand().expect("required root command");
    if group == "version" {
        return Ok(Command::Version);
    }
    let (action, args) = args.subcommand().expect("required host action");
    let path = |name: &str| {
        args.get_one::<PathBuf>(name)
            .expect("required path")
            .clone()
    };
    Ok(match (group, action) {
        ("asp-agent", "run") => Command::Agent {
            root: path("root"),
            config: path("config"),
        },
        ("oci", "managed-relay") => Command::ManagedRelay {
            directory: path("directory"),
            ipc: path("ipc"),
            guest_uid: *args
                .get_one::<u32>("guest-uid")
                .expect("required Guest UID"),
            deployment: path("deployment"),
        },
        ("confidential", "broker") => Command::Broker {
            root: path("root"),
            service: *args
                .get_one::<Uuid>("service")
                .expect("required service ID"),
        },
        ("confidential", "workload") => Command::Workload {
            root: path("root"),
            deployment: path("deployment"),
        },
        // The operator never gets a generic external subcommand or an arbitrary
        // command line. Only the explicitly registered operations reach here.
        ("confidential", "runtime") if capabilities.contains(&Capability::RuntimeManager) => {
            operator_command(action, args)
        }
        ("confidential", _) if capabilities.contains(&Capability::Operator) => {
            operator_command(action, args)
        }
        _ => {
            return Err(Error::raw(
                clap::error::ErrorKind::InvalidSubcommand,
                "Unregistered host command",
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn invoke(caps: &[Capability], tail: &str) -> Result<Command, Error> {
        parse(caps, std::iter::once("actr").chain(tail.split_whitespace()))
    }

    #[test]
    fn every_capability_combination_registers_exactly_its_own_actions() {
        use Capability::*;
        let actions = [
            (Agent, "asp-agent run --root r --config c"),
            (
                Broker,
                "confidential broker --root r --service 00000000-0000-0000-0000-000000000001",
            ),
            (Workload, "confidential workload --root r --deployment d"),
            (
                ManagedRelay,
                "oci managed-relay --directory dir --ipc socket --guest-uid 7 --deployment d",
            ),
            (Operator, "confidential inventory r"),
            (RuntimeManager, "confidential runtime status r"),
        ];
        for mask in 0..(1 << actions.len()) {
            let caps: Vec<_> = actions
                .iter()
                .enumerate()
                .filter_map(|(i, &(c, _))| (mask & (1 << i) != 0).then_some(c))
                .collect();
            grammar(&caps).debug_assert();
            assert_eq!(invoke(&caps, "version").unwrap(), Command::Version);
            assert_eq!(invoke(&caps, "--version").unwrap(), Command::Version);
            for (cap, line) in actions {
                assert_eq!(
                    invoke(&caps, line).is_ok(),
                    caps.contains(&cap),
                    "{caps:?} {line}"
                );
            }
        }
    }

    #[test]
    fn hidden_roles_are_absent_even_from_help() {
        use Capability::*;
        let help = |caps: &[Capability], command: &str| {
            let err = invoke(caps, command).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::DisplayHelp);
            err.to_string()
        };
        let root = help(&[Agent, Agent], "--help");
        assert!(
            root.contains("asp-agent") && !root.contains("confidential") && !root.contains("oci")
        );
        let leaf = help(&[Broker], "confidential --help");
        assert!(
            leaf.contains("broker") && !leaf.contains("workload") && !leaf.contains("evidence")
        );
        let manager = help(&[RuntimeManager], "confidential --help");
        assert!(
            manager.contains("runtime")
                && !manager.contains("evidence")
                && !manager.contains("inventory")
        );
        assert!(invoke(&[RuntimeManager], "confidential approve doc key path").is_err());
        let ops = help(&[Operator], "confidential --help");
        assert!(ops.contains("evidence") && !ops.contains("broker") && !ops.contains("workload"));
        assert!(
            invoke(&[Operator], "confidential broker --help")
                .is_err_and(|e| e.kind() != ErrorKind::DisplayHelp)
        );
    }

    #[test]
    fn typed_actions_do_not_fall_through_to_operator() {
        use Capability::*;
        let caps = &[Agent, Broker, Workload, ManagedRelay, Operator];
        let id = Uuid::from_u128(1);
        assert_eq!(
            invoke(caps, "asp-agent run --config c --root r").unwrap(),
            Command::Agent {
                root: "r".into(),
                config: "c".into()
            }
        );
        assert_eq!(
            invoke(
                caps,
                &format!("confidential broker --root r --service {id}")
            )
            .unwrap(),
            Command::Broker {
                root: "r".into(),
                service: id
            }
        );
        assert_eq!(
            invoke(caps, "confidential workload --deployment d --root r").unwrap(),
            Command::Workload {
                root: "r".into(),
                deployment: "d".into()
            }
        );
        assert_eq!(
            invoke(
                caps,
                "oci managed-relay --directory a --guest-uid 7 --ipc b --deployment c"
            )
            .unwrap(),
            Command::ManagedRelay {
                directory: "a".into(),
                ipc: "b".into(),
                guest_uid: 7,
                deployment: "c".into()
            }
        );
        for bad in [
            "version --config foo",
            "asp-agent run --root r --config c --root r",
            "asp-agent run --root r --config c --other",
            "confidential broker --service unknown --root r",
            "confidential workload --root r",
            "confidential workload --deployment d --root r --deployment d",
            "oci managed-relay --directory a --guest-uid 4294967296 --ipc b --deployment c",
        ] {
            assert!(invoke(caps, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_explicit_operator_grammars_forward_the_original_words() {
        let caps = &[Capability::Operator, Capability::RuntimeManager];
        for line in [
            "evidence inspect c r p f",
            "evidence verify c r p f cfg",
            "evidence audit k d",
            "approve doc k d",
            "policy spec",
            "profile r",
            "check-spool r p",
            "sign-deployment doc k release out",
            "inventory root",
            "runtime stage root bundle",
            "runtime status root",
            "runtime process root 1",
            "runtime download root origin ca destination",
            "runtime recover root",
            "runtime activate root digest",
            "recover root lease",
        ] {
            let words = line.split_whitespace().map(str::to_owned).collect();
            assert_eq!(
                invoke(caps, &format!("confidential {line}")).unwrap(),
                Command::Operator(words)
            );
        }
        assert_eq!(
            parse(
                caps,
                ["actr", "confidential", "policy", "A path/With spaces"]
            )
            .unwrap(),
            Command::Operator(vec!["policy".into(), "A path/With spaces".into()])
        );
        for bad in [
            "confidential unknown",
            "confidential broker --root r --service s",
            "confidential -- workload",
            "confidential evidence broker",
            "confidential evidence inspect a b c",
            "confidential inventory r extra",
            "confidential policy --root r",
            "confidential runtime run r",
            "confidential runtime stage r b e",
            "confidential runtime activate r",
            "confidential runtime download r u c",
            "confidential runtime process r",
            "confidential recover r",
        ] {
            assert!(invoke(caps, bad).is_err(), "{bad}");
        }
    }
}
