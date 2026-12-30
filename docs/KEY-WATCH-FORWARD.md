# The key watch, forwarded to the management account

**Status:** draft plan for the owner, GC #12731 (the owner's choice c on
GC #12690: the in-account fixes now for staging, this before production).
Nothing here is built or deployed. Each change in the management account,
each deploy, and the SCP each need their own go from the owner, whose
account the management account is.

## What it closes

The key watch (README "The watch") is in the same account as the site
keys. An administrator of that account can cut every path it reports on
faster than it reports itself: one CloudFormation update that drops the
subscriptions and the alarms, or two quick calls (a filter policy on a
subscription, then `DisableAlarmActions`). The README states this as a
known limit for staging. **Production waits for this plan:** no
production key signs anything before the forward is in place and its
checks (below) have passed.

After it, every event the watch matches also reaches the management
account, where it is logged and emailed. An SCP, which can't be changed
from inside the account, denies an administrator of a votes account the
ways this plan knows of to stop or change that forward, or to take the
account out of the organization. The checks after deploy try each one. A forward that stops anyway (an outage,
a cause nobody planned for) raises an alarm in the management account
within three hours, from the watch's hourly heartbeat.

What it does not change:
- **An administrator of the management account** can still silence it.
  That is the owner. The organization trail is the management account's
  too.
- **Delay:** an event reaches the management account when CloudTrail has
  handed it to EventBridge in the votes account, usually within minutes.
  A signature is reported, and possibly after the list is served.
- **The organization trail:** the forward gets its events from CloudTrail, so it
  depends on the organization trail, which is the management account's
  (a votes administrator can't stop it). It must stay logging, record
  read and write management events, and exclude no event source
  (`ExcludeManagementEventSources` empty, `kms.amazonaws.com` above all).
  A trail stopped anyway is seen by the central heartbeat, after three
  hours.
- **Detection, not prevention:** an administrator of a votes account who
  can change the key policy can still sign. It is seen, from outside the
  account, and it can't be hidden.

## The parts

Three parts. Everything is in `us-east-1`, where the keys are.

### 1. In the management account: the receiving end

A CDK stack, `VotesKeyWatchCentral`, deployed by the owner in the
management account:

- **An event bus,** `vettid-votes-key-watch`. Its resource policy allows
  `events:PutEvents` only from the forward's role in each votes account
  (`aws:PrincipalArn`, by exact ARN), and only for its rule
  (`aws:SourceArn`), nothing else.
- **The watch's patterns, applied here.** Rules on that bus match the same
  events the in-account watch matches, built by the same code
  (`cdk/lib/votes-stack.ts` exports the patterns; the votes stack's
  template doesn't change, and a test says so), with each votes account's
  key ARNs and names as parameters, and the `account` of each event
  matched. Every rule here also requires `source` (`aws.kms` and the like)
  and `detail-type` `AWS API Call via CloudTrail`, so an event a caller
  made with `PutEvents` that only looks like one in its `detail` is never
  matched, and `replay-name` absent, so an old event replayed from an
  archive is not either. Each match goes to a log group kept for good and to a topic,
  `vettid-votes-key-watch-central`, which emails the owner. The line is
  the in-account watch's: the operation, what it acted on, the caller's
  identity type, role and temporary key id, the event id, and never the
  session name, which is an email address.
- **The heartbeat, checked here.** The watch's function describes the
  site key every hour (README "The heartbeat"). That call is forwarded
  like any other, and a rule here logs it in a log group of its own. That
  rule, and the ones that match `Sign`, are in state
  `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`: EventBridge delivers a
  forwarded read-only event only to a rule in that state, on the
  receiving bus as on the sending one.
  **Three hours without one raise an alarm here,** which emails the same
  topic. So a forward that stopped, for any reason, is seen without
  waiting for a signature. In the votes account, `PutMetricData` or
  `PutLogEvents` can fake that account's heartbeat. They can't fake this
  one, whose metric and log group are in the management account.
- **A flood is reported:** an alarm here on the rate of matched events, so
  that a burst meant to bury one signature's email is itself emailed.
- **The subscription is confirmed by an authenticated call,** as in the
  votes accounts, so unsubscribing needs a signed-in call.

### 2. In each votes account: the forward

One rule and one role, deployed into each votes account **from the
management account as a CloudFormation stack set**, not by the votes
stack (see "Who deploys the forward", below):

- **The rule,** `vettid-votes-<env>-kw-forward`, on the default bus, in
  state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` (as the watch's,
  so that `Sign` and the heartbeat's `DescribeKey` are included). It
  matches, with `detail-type` `AWS API Call via CloudTrail` and its
  AWS `source`, **every write management event of the services the watch
  reads** (KMS, IAM, CloudFormation, EventBridge, Lambda, CloudWatch,
  CloudWatch Logs, SNS, SQS, CloudTrail), **and every KMS event on the
  two keys**, read-only ones included (`Sign`, the heartbeat's
  `DescribeKey`). No other read-only event is forwarded: the watch
  matches none, and they are the bulk of the volume. Each event goes,
  unchanged, to the bus above, with EventBridge's longest retry (24
  hours). The rule changes only when a key does, so the SCP rarely has
  to let anything through, and what is matched is decided in the
  management account. Its name is inside the watch's prefix
  (`vettid-votes-<env>-kw-`), so the in-account watch reports a change to
  it as well.
- **The role,** `vettid-votes-<env>-key-watch-forward`, which only
  EventBridge may assume, for that rule alone (`aws:SourceArn`), and which
  may only `events:PutEvents` on the bus above.

### 3. The SCP

One service control policy, `vettid-votes-key-watch-forward`, attached by
the owner to each votes account (not to an organizational unit, so no
other account is affected). SCPs apply to every principal of a member
account, its root user included, and not to AWS's service-linked roles.
It denies every principal of the account **except the stack set's
execution role, by its exact ARN** (`stacksets-exec-<hash>`, read from
the account after the stack set's first deploy; never a wildcard, which
a role an administrator made could match):

- any change to the forward rule or its targets (`PutRule`,
  `DisableRule`, `DeleteRule`, `PutTargets`, `RemoveTargets`, tags);
- any change to the forward's role (its trust and permission policies,
  a boundary, its deletion) and passing it to anything (`iam:PassRole`);
- any change to the stack set's stack instance in the account:
  `UpdateStack`, `DeleteStack` (with `--retain-resources` too),
  `CreateChangeSet`, `ExecuteChangeSet`, `CancelUpdateStack`,
  `ContinueUpdateRollback`, `SetStackPolicy`,
  `UpdateTerminationProtection`, and importing the forward's resources
  into another stack;
- `events:UpdateEventBus` on the default bus: a customer key on it
  encrypts its rules' patterns and targets, so a key put on it and then
  disabled could stop every rule on it, the forward included (how
  EventBridge behaves then isn't documented; the deny makes it moot);
- `events:CreateArchive`, `UpdateArchive` and `StartReplay` on the
  default bus, so old events can't be replayed into the forward (the
  central rules also refuse replayed events, above);
- `organizations:LeaveOrganization`: an account outside the
  organization has no SCP.

It also denies **every** principal of the account, with no exception:
- creating, changing, tagging, assuming (`sts:AssumeRole`) or passing
  any role named `stacksets-exec-*`, and deleting one. The execution role
  is an ordinary role, so the SCP applies to it. StackSets makes and
  changes it through AWS's service-linked role, which no SCP restricts,
  so the deny doesn't stop StackSets;
- any CloudFormation call that passes the execution role
  (`cloudformation:RoleArn`);
- assuming or passing the forward's role (only EventBridge uses it).

SCPs are limited to 5,120 characters. The PR measures this one against
that limit in a test.

## Who deploys the forward

This is the one real choice in the plan.

- **a. A stack set from the management account (recommended).** The
  SCP's only exception is the stack set's execution role, which only the
  management account's StackSets can use (with no delegated StackSets
  administrator, below). Every change to the forward is a stack set
  update by the owner.
- **b. The votes stack, as the card first said.** Then the SCP has to
  let the votes stack's CloudFormation role change the forward. Anyone
  who can deploy the votes stack can then remove it in one update. That
  update's own event is forwarded, but only if CloudTrail delivers it
  before CloudFormation deletes the rule, usually seconds. That is the
  race this plan is meant to close, so b only makes it narrower.

## What is forwarded, and its cost

- **Every write event of the watched services, and every KMS event on
  the keys** (recommended, as above). The management account decides
  what is matched, and the forward changes only with a key. Cost:
  EventBridge charges the sending account for events sent to another
  account, as custom events. The count isn't measured yet. Before the
  first deploy, the owner counts the votes accounts' events of that kind
  in a week, from the organization trail, and the plan gets the real
  figure. An administrator who floods the forward pays for it in their
  own account and is seen (the central rate alarm). A flood long enough
  to make EventBridge drop events after its 24 hours of retries also
  stops the heartbeat, which raises the central alarm.
- **Only what the watch matches.** Fewer events, but then the forward
  changes whenever the watch does. Each change is a stack set update, and
  the patterns live in an account that the SCP protects only partly.

## Before the first deploy (the owner checks; nothing here can be checked from this machine)

- The organization has all features enabled, and the SCP policy type is
  enabled on its root.
- StackSets trusted access with Organizations is turned on.
- **No delegated administrator** for StackSets or for Organizations
  policies, or none in an account that a votes administrator controls.
  A delegated StackSets administrator could deploy through the execution
  role, and a delegated policy administrator could detach the SCP. This
  stays a standing check: registering one later reopens the hole.
- The organization trail is as described in "What it does not change".
- Each votes account is a member of this organization (staging's trail
  is an organization trail, so staging is).
- The SCPs already attached to the votes accounts leave the forward's
  actions allowed.

## Order, each step with its own go

1. **This plan** is approved, or changed.
2. **A PR in vettid/votes**:
   - the stack set's template and `VotesKeyWatchCentral`, both in CDK;
   - the SCP as JSON, with a test that its names are the template's;
   - the watch's patterns exported, with the votes stack's template
     byte-identical before and after;
   - tests.
3. **The central stack** is deployed in the management account, with
   staging's values. Its subscription is confirmed with
   `--authenticate-on-unsubscribe true`.
4. **The stack set** is deployed to the staging account.
5. **The SCP** is attached to the staging account, with the execution
   role's exact ARN read from that account after step 4.
6. **The checks below** are run on staging.
7. **Production:** after the first deploy of the production votes stack,
   which makes its keys and signs nothing, the central stack is updated
   with production's values. Then the stack set goes to production, the
   SCP is attached there, and the checks are run again. **Only then is
   the first production publish allowed.**

## The checks after deploy

- **A test event is seen in the management account:** a `PutRule` that
  rewrites a watch rule's description as it was arrives in its log group
  and is emailed from the central topic, with no session name in either.
- **The heartbeat arrives there** every hour, which also shows that a
  read-only event survives the forward. If it doesn't, the rules here
  need another state, and the plan is changed before production.
- **A signature** with the publish role (the README's test signature)
  arrives there too.
- **The SCP holds:** as an administrator of the votes account, each of
  `DisableRule` on the forward rule, `RemoveTargets`, `UpdateAssumeRolePolicy` on
  the forward's role, `UpdateEventBus` on the default bus and
  `LeaveOrganization`, `CreateArchive` and `AssumeRole` of the execution role are refused (`AccessDenied`, naming an SCP). These
  are refused calls, so they change nothing.
- **A faked event is refused:** `PutEvents` on the votes account's
  default bus with a source of `aws.kms` fails, so events with an AWS
  source come only from AWS (AWS doesn't document this, so it is
  checked). The same call, from a principal of the votes account that
  isn't the forward's role, on the central bus, fails too. A custom event
  whose `detail` imitates the heartbeat isn't matched there.
- **The execution role's exception can't be claimed:** as an
  administrator of the votes account, `CreateRole` of a role named
  `stacksets-exec-test` is refused.
- **The heartbeat alarm works:** with the owner's go, the forward is
  disabled from the management account through the stack set for three
  hours, then put back. The central heartbeat alarm fires, then
  recovers.
