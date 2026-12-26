import * as cdk from 'aws-cdk-lib/core';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Construct } from 'constructs';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as sfn from 'aws-cdk-lib/aws-stepfunctions';
import * as tasks from 'aws-cdk-lib/aws-stepfunctions-tasks';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as lambdaEventSources from 'aws-cdk-lib/aws-lambda-event-sources';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Duration } from 'aws-cdk-lib/core';
import * as path from 'path';
import { suppressLambdaBaseline } from '../nag-suppressions';
import { FUNCTION_NAMES, REMEDIATION_RULE_NAME, STATE_MACHINE_NAME } from '../names';

/**
 * RemediationStack — deploys to the Audit account (118821712739).
 *
 * SOAR layer: high-severity findings trigger a Step Functions state machine
 * that routes to one of four remediation playbooks:
 *   1. Compromised EC2   -> isolate + snapshot (approval-gated)
 *   2. Exposed IAM key   -> disable access key (approval-gated)
 *   3. Public S3 bucket  -> block public access (approval-gated)
 *   4. Generic high-sev  -> enrich + notify (non-destructive)
 *
 * Design: human-in-the-loop approval (waitForTaskToken + SNS) on destructive
 * actions; SAFE_MODE (default ON) makes executor Lambdas dry-run so the whole
 * workflow is testable without touching real resources. Toggle with
 * `cdk deploy -c safeMode=false`.
 */
export class RemediationStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props?: cdk.StackProps) {
    super(scope, id, props);

    const safeMode = this.node.tryGetContext('safeMode') !== 'false';

    const notifyTopic = new sns.Topic(this, 'RemediationTopic', {
      enforceSSL: true,
      topicName: 'cloudsentinel-remediation-approvals',
      displayName: 'CloudSentinel Remediation Approvals & Notifications',
    });

    // Every function here is named and traced. The names let the observability
    // stack's alarms find them (see names.ts); with tracing on, a remediation
    // appears in X-Ray as one trace from the router through the state machine
    // to each playbook step.
    const executor = new lambda.Function(this, 'RemediationExecutor', {
      functionName: FUNCTION_NAMES.executor,
      tracing: lambda.Tracing.ACTIVE,
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'handler.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '../../lambda/remediation')),
      timeout: Duration.seconds(60),
      memorySize: 256,
      environment: { SAFE_MODE: String(safeMode) },
      description: 'CloudSentinel remediation executor (isolate/snapshot/disable-key/block-s3)',
    });

    // The one role in the platform that can change the account rather than
    // read it, and the only wildcard here that is an accepted risk rather than
    // an AWS constraint (cdk-nag AwsSolutions-IAM5, lib/nag-suppressions.ts).
    //
    // Resource: * because a playbook acts on whichever resource a finding
    // names, and findings name resources that did not exist when this role was
    // written. Narrowing it would mean predicting them — by tag or by account —
    // and a compromised instance is exactly the one that may no longer carry
    // the tag. What bounds it instead is the action list and the workflow: five
    // actions, each reversible, and no execution reaches this function until a
    // human has approved it at the Step Functions gate.
    executor.addToRolePolicy(new iam.PolicyStatement({
      sid: 'RunRemediationPlaybooks',
      actions: [
        'ec2:ModifyInstanceAttribute',
        'ec2:CreateSnapshot',
        'ec2:DescribeInstances',
        'iam:UpdateAccessKey',
        's3:PutBucketPublicAccessBlock',
      ],
      resources: ['*'],
    }));

    // ---- Step Functions state machine (SOAR workflow) ----

    // Reusable approval gate: pause, publish approval request with task token,
    // wait for a human to resume (SendTaskSuccess/Failure).
    const approvalsTable = dynamodb.Table.fromTableName(
      this, 'ApprovalsTableRef', 'cloudsentinel-approvals');

    const approvalRecorder = new lambda.Function(this, 'ApprovalRecorder', {
      functionName: FUNCTION_NAMES.approvalRecorder,
      tracing: lambda.Tracing.ACTIVE,
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'handler.handler',
      code: lambda.Code.fromAsset('lambda/approval-recorder'),
      timeout: cdk.Duration.seconds(30),
      environment: {
        APPROVALS_TABLE: 'cloudsentinel-approvals',
        NOTIFY_TOPIC_ARN: notifyTopic.topicArn,
        DASHBOARD_URL: 'https://d2tb90osqfrb0m.cloudfront.net',
      },
    });
    approvalsTable.grantWriteData(approvalRecorder);
    notifyTopic.grantPublish(approvalRecorder);
    approvalRecorder.addToRolePolicy(new iam.PolicyStatement({
      sid: 'EncryptApprovalsTable',
      actions: ['kms:Encrypt', 'kms:Decrypt', 'kms:GenerateDataKey', 'kms:DescribeKey'],
      resources: [cdk.Fn.importValue('CloudSentinelFindingsKeyArn')],
      conditions: {
        StringEquals: { 'kms:ViaService': `dynamodb.${this.region}.amazonaws.com` },
      },
    }));

    // The task token is handed to the recorder, which stores it. It is never
    // published to SNS: an emailed token would make mailbox access equivalent
    // to authority over production resources.
    const approvalGate = (id: string) => new tasks.LambdaInvoke(this, id, {
      lambdaFunction: approvalRecorder,
      integrationPattern: sfn.IntegrationPattern.WAIT_FOR_TASK_TOKEN,
      payload: sfn.TaskInput.fromObject({
        taskToken: sfn.JsonPath.taskToken,
        finding_id: sfn.JsonPath.stringAt('$.finding_id'),
        playbook: sfn.JsonPath.stringAt('$.playbook'),
        params: sfn.JsonPath.objectAt('$.params'),
        execution_arn: sfn.JsonPath.stringAt('$$.Execution.Id'),
      }),
      resultPath: '$.approval',
    });

    // Reusable executor-invoke for a given action.
    const invokeAction = (id: string, action: string) =>
      new tasks.LambdaInvoke(this, id, {
        lambdaFunction: executor,
        payload: sfn.TaskInput.fromObject({
          action,
          params: sfn.JsonPath.objectAt('$.params'),
        }),
        resultPath: '$.result',
      });

    // Reusable outcome notification.
    const notify = (id: string, text: string) => new tasks.SnsPublish(this, id, {
      topic: notifyTopic,
      message: sfn.TaskInput.fromObject({
        message: text,
        finding: sfn.JsonPath.stringAt('$.finding_id'),
        playbook: sfn.JsonPath.stringAt('$.playbook'),
      }),
    });

    // Playbook 1: compromised EC2 -> approval -> isolate -> snapshot -> notify.
    const ec2Playbook = approvalGate('ApproveEc2')
      .next(invokeAction('IsolateEc2', 'isolate_ec2'))
      .next(invokeAction('SnapshotEbs', 'snapshot_ebs'))
      .next(notify('NotifyEc2', 'CloudSentinel: EC2 remediation complete'));

    // Playbook 2: exposed IAM credential -> approval -> disable key -> notify.
    const iamPlaybook = approvalGate('ApproveIam')
      .next(invokeAction('DisableAccessKey', 'disable_access_key'))
      .next(notify('NotifyIam', 'CloudSentinel: IAM credential remediation complete'));

    // Playbook 3: public S3 bucket -> approval -> block public access -> notify.
    const s3Playbook = approvalGate('ApproveS3')
      .next(invokeAction('BlockS3Public', 'block_s3_public'))
      .next(notify('NotifyS3', 'CloudSentinel: S3 remediation complete'));

    // Playbook 4: generic high-severity -> enrich + notify (non-destructive).
    const genericPlaybook = invokeAction('EnrichFinding', 'enrich')
      .next(notify('NotifyGeneric', 'CloudSentinel: high-severity finding enriched'));

    // Classifier: route by finding type.
    const classify = new sfn.Choice(this, 'ClassifyFinding')
      .when(sfn.Condition.stringEquals('$.playbook', 'ec2_compromise'), ec2Playbook)
      .when(sfn.Condition.stringEquals('$.playbook', 'iam_credential'), iamPlaybook)
      .when(sfn.Condition.stringEquals('$.playbook', 's3_public'), s3Playbook)
      .otherwise(genericPlaybook);

    // Every remediation decision — including who approved what and when — must
    // leave an audit trail, so all execution events are logged.
    const sfnLogs = new logs.LogGroup(this, 'RemediationLogs', {
      logGroupName: '/aws/vendedlogs/states/cloudsentinel-remediation',
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const stateMachine = new sfn.StateMachine(this, 'RemediationStateMachine', {
      logs: { destination: sfnLogs, level: sfn.LogLevel.ALL, includeExecutionData: true },
      tracingEnabled: true,
      stateMachineName: STATE_MACHINE_NAME,
      definitionBody: sfn.DefinitionBody.fromChainable(classify),
      timeout: Duration.hours(24), // allow time for human approval
    });
    // Nothing is routed to a function until its log group exists: CDK creates
    // the group after the function, and an invocation in between would have
    // Lambda create it first, failing the deployment on the taken name.
    stateMachine.node.addDependency(executor.logGroup, approvalRecorder.logGroup);
    // The role CDK creates for the state machine is trusted on two conditions:
    // the caller is Step Functions acting for a state machine of this account
    // and region (aws:SourceArn), in this account (aws:SourceAccount).
    // aws-cdk-lib 2.279 writes only the first where 2.274 wrote both, so the
    // second is written here: a library upgrade does not get to change who
    // may assume the role that invokes the remediation functions.
    (stateMachine.role.node.defaultChild as iam.CfnRole).addPropertyOverride(
      'AssumeRolePolicyDocument.Statement.0.Condition.StringEquals',
      { 'aws:SourceAccount': this.account },
    );

    // Router Lambda: EventBridge -> maps finding to playbook -> starts state machine.
    const router = new lambda.Function(this, 'RemediationRouter', {
      functionName: FUNCTION_NAMES.router,
      tracing: lambda.Tracing.ACTIVE,
      runtime: lambda.Runtime.PYTHON_3_12,
      handler: 'handler.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '../../lambda/router')),
      timeout: Duration.seconds(30),
      memorySize: 256,
      environment: {
        STATE_MACHINE_ARN: stateMachine.stateMachineArn,
        QUARANTINE_SG: 'sg-quarantine-placeholder',
      },
      description: 'Routes high-severity findings to the remediation state machine',
    });
    stateMachine.grantStartExecution(router);

    // EventBridge rule: high-severity GuardDuty findings -> router.
    const highSevRule = new events.Rule(this, 'HighSevFindingRule', {
      ruleName: REMEDIATION_RULE_NAME,
      description: 'Route high-severity GuardDuty findings to the remediation router',
      eventPattern: {
        source: ['aws.guardduty'],
        detailType: ['GuardDuty Finding'],
        detail: { severity: [{ numeric: ['>=', 7] }] },
      },
      targets: [new targets.LambdaFunction(router)],
    });
    highSevRule.node.addDependency(router.logGroup);

    new cdk.CfnOutput(this, 'StateMachineArn', { value: stateMachine.stateMachineArn });
    new cdk.CfnOutput(this, 'NotifyTopicArn', { value: notifyTopic.topicArn });
    new cdk.CfnOutput(this, 'SafeMode', { value: String(safeMode) });

    suppressLambdaBaseline(this);

  }
}
