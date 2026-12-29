---
page_title: "stegra_rotation Resource"
---

# stegra_rotation

Coordinates multi-slot credential rotation without storing secret material. The
resource exposes monotonically increasing numeric generations that can drive
ordinary resource replacement, `keepers`, and `*_wo_version` arguments.

```hcl
resource "stegra_rotation" "example" {
  rotation_period = "2160h" # maximum intended credential age: 90 days
}
```

`rotation_period` is the only required policy. By default, the resource derives
`rotate_before` as `rotation_period / (size + 1)`, rotates one slot every
`(rotation_period - rotate_before) / size`, and uses that available interval as
the rollout window. With a 90-day period and two slots, these values are all 30
days.

Initial expirations are staggered to establish that cadence immediately. For a
90-day, two-slot rotation, slot `0` initially expires in 90 days and slot `1`
in 60 days. At day 30, slot `1` receives a new generation with a fresh 90-day
expiration; at day 60, slot `0` does the same.

## Enabling scheduled rotations

Scheduled rotations are disabled by default. This is a behavior change for
existing configurations. Set up an explicit rotation job before upgrading.
Normal plans still create new resources and process policy changes without
advancing due slots. Upgrading existing state requires no configuration edits
and leaves existing credentials and their expiration timestamps unchanged.

Set `STEGRA_ROTATION_ENABLED=true` for the dedicated rotation job:

```sh
export STEGRA_ROTATION_ENABLED=true
terraform plan -out=rotation.tfplan
# Review the saved plan before applying it.
terraform apply rotation.tfplan
unset STEGRA_ROTATION_ENABLED
```

Keep the variable scoped to this job. Unset or `false` disables scheduled
advances. The opt-in controls planning, so unsetting the variable does not
remove a rotation from an existing saved plan.

When a rotation is due and enabled, one successful apply increments only the inactive
slot and makes it preferred. It schedules the next rotation relative to that
apply instead of catching up every missed interval, so a delayed pipeline never
rotates all slots back-to-back in a single apply. Every slot credential must
remain accepted by the target system while consumers converge.

After each rotation, the previous credential's slot is protected until the
minimum overlap (`rollout_timeout`) has elapsed. The next rotation still has to
be due. No acknowledgement or consumer API access is required. The window
starts when the coordinator records the new generation, so choose a window
that covers publication, secret synchronization, and workload reloads. The
provider cannot confirm consumer adoption or extend an existing credential's
expiration; a failed delivery can outlast the window.

Changing `rotation_period` leaves existing slot generations and expiration
timestamps unchanged. A shorter schedule can bring the next rotation forward,
but cannot shorten an overlap that was already recorded. The new duration
applies as each slot is replaced.

On upgrade, an existing pending acknowledgement is cleared by an in-place
apply without rotating a slot, even if scheduled rotation is enabled. The
existing overlap deadline is preserved. Remove legacy `acknowledged_generation`
configuration and stop setting `STEGRA_ROTATION_ACKNOWLEDGEMENTS`; neither
controls scheduling anymore.

## Ordinary resources

Use `slots` directly with `for_each`, and use `each.value.generation` as a
`keeper` or replacement trigger. `each.value.expires_at` is stable
for that generation and advances only when its slot rotates. For APIs that take
a relative duration, use `each.value.lifetime_seconds` and round up to the unit
required by the API. Secret values used by
ordinary resources remain in Terraform state.
See `examples/rotation/local` and `examples/rotation/gitlab`.

## Ephemeral and write-only resources

Retrieve or generate the slot value in an ephemeral block, then pass the
corresponding numeric slot generation to the destination's `*_wo_version`
argument. An ephemeral value must come from a durable backend if multiple
consumers need to converge safely across retries. See
`examples/rotation/aws-write-only`.

## Arguments

- `rotation_period` — required maximum intended credential age as a Go
  duration, such as `2160h` for 90 days.
- `size` — number of independently valid credential slots; defaults to `2` and
  requires replacement when changed.
- `rotate_before` — optional safety window; inferred when omitted.
- `rollout_timeout` — optional minimum overlap; defaults to the shorter of
  `rotate_before` and `rotation_interval`.
- `acknowledged_generation` — deprecated compatibility argument; does not control
  scheduling.

## Read-only attributes

- `id` — stable opaque string identifier.
- `generation` — global rotation-event counter. Do not use it as a per-slot
  write-only version; use `slots[*].generation`.
- `slots` — iterable map keyed from `"0"` through `"size-1"`. Each value contains
  a numeric `generation`, a stable RFC3339 `expires_at` timestamp, and the
  requested `lifetime_seconds` rounded up to a whole second. Generations from
  older provider versions gain a lifetime value when their slot next rotates.
- `active_slot`, `active_generation` — currently preferred credential.
- `rollout_deadline` — end of the last recorded minimum overlap, if any.
- `rollout_pending` — legacy flag, cleared on apply.
- `rotation_interval` — derived time between slot changes.
- `next_rotation_at` — RFC3339 timestamp set once during a successful apply.

The resource coordinates generations and overlap timing only. It does
not create, persist, verify, or revoke secrets, does not verify the actual
expiration returned by a downstream API, and does not run Terraform on a
schedule. `expires_at` is the expiration the downstream resource
should request.

Rotation is evaluated during planning. Scheduled automation must create a fresh
plan; applying an old saved plan does not re-evaluate a deadline that passed
after that plan was created. Missed schedules and expired requested deadlines
produce diagnostics, while recovery still advances at most one slot per apply.
