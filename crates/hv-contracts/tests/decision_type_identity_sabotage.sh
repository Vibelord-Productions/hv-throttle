#!/usr/bin/env bash
# Run only in a managed job: plant each AR-3 duplicate and require its assertion.
set -euo pipefail
out=${BUILD_ARTIFACT_DIR:?managed job artifact directory required}/decision-type-sabotage
mkdir -p "$out"
request=crates/hv-contracts/src/conversation/rocket_app/request.rs
cp "$request" "$out/request.rs.original"
trap 'cp "$out/request.rs.original" "$request"' EXIT

cargo test --locked -p hv-contracts --all-features --test decision_type_identity
for name in DecisionKind OptionRole; do
    cp "$out/request.rs.original" "$request"
    SABOTAGE_ENUM=$name perl -0777 -i -pe '
        my $name = $ENV{SABOTAGE_ENUM};
        my $other = $name eq "DecisionKind" ? "OptionRole" : "DecisionKind";
        open my $input, "<", "crates/hv-contracts/src/conversation/index.rs" or die $!;
        my $index = do { local $/; <$input> };
        my ($duplicate) = $index =~ /(wire_enum! \{\n(?:(?!wire_enum!).)*?pub enum \Q$name\E \{.*?\n    \}\n\})/s;
        die "missing shared enum $name" unless defined $duplicate;
        s{pub use crate::conversation::index::\{DecisionKind, OptionRole\};}
         {pub use crate::conversation::index::$other;\n\n$duplicate}
            or die "missing shared re-export";
    ' "$request"
    case $name in
        DecisionKind) detector=decision_kind_has_one_type_identity ;;
        OptionRole) detector=option_role_has_one_type_identity ;;
    esac
    status=0
    cargo test --locked -p hv-contracts --all-features --test decision_type_identity \
        "$detector" -- --exact > "$out/$name.log" 2>&1 || status=$?
    cat "$out/$name.log"
    test "$status" -eq 101
    grep -F "test $detector ... FAILED" "$out/$name.log"
    grep -F "AR-3: $name must have one definition" "$out/$name.log"
    grep -F 'test result: FAILED. 0 passed; 1 failed;' "$out/$name.log"
    printf 'SABOTAGE DETECTED: %s duplicate, assertion %s\n' "$name" "$detector"
done
cp "$out/request.rs.original" "$request"
cmp "$out/request.rs.original" "$request"
cargo test --locked -p hv-contracts --all-features --test decision_type_identity
