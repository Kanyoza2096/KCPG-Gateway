'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  EVENTS,
  NAMESPACES,
  EVENT_NAMESPACE,
  canonicalEventName,
} = require('../src/contracts/events');

describe('KDO Python event contract', () => {
  it('registers reliability.escalation as a system event', () => {
    const type = canonicalEventName('reliability.escalation');
    assert.equal(type, EVENTS.RELIABILITY_ESCALATION);
    assert.equal(EVENT_NAMESPACE[type], NAMESPACES.SYSTEM);
    assert.ok(Object.values(EVENTS).includes(type));
  });

  it('registers operator.task.created as a dashboard event', () => {
    const type = canonicalEventName('operator.task.created');
    assert.equal(type, EVENTS.OPERATOR_TASK_CREATED);
    assert.equal(EVENT_NAMESPACE[type], NAMESPACES.DASHBOARD);
    assert.ok(Object.values(EVENTS).includes(type));
  });

  it('registers scheduled Director content mission requests on the workforce stream', () => {
    const type = canonicalEventName('director.scheduled_content_mission.requested');
    assert.equal(type, EVENTS.DIRECTOR_SCHEDULED_CONTENT_MISSION_REQUESTED);
    assert.equal(EVENT_NAMESPACE[type], NAMESPACES.WORKFORCE);
    assert.ok(Object.values(EVENTS).includes(type));
  });

  it('registers the Director automation job recovery request as a system event', () => {
    const type = canonicalEventName('director.automation_job_recovery.requested');
    assert.equal(type, EVENTS.DIRECTOR_AUTOMATION_JOB_RECOVERY_REQUESTED);
    assert.equal(EVENT_NAMESPACE[type], NAMESPACES.SYSTEM);
    assert.ok(Object.values(EVENTS).includes(type));
  });

  it('registers Director cognition shadow telemetry as dashboard events', () => {
    const cases = [
      ['director_decision_trace', EVENTS.DIRECTOR_DECISION_TRACE],
      ['director_cognition_cycle', EVENTS.DIRECTOR_COGNITION_CYCLE],
    ];

    for (const [pythonName, expected] of cases) {
      const type = canonicalEventName(pythonName);
      assert.equal(type, expected);
      assert.equal(EVENT_NAMESPACE[type], NAMESPACES.DASHBOARD);
      assert.ok(Object.values(EVENTS).includes(type));
    }
  });

  it('registers platform.state.updated as a system event', () => {
    const type = canonicalEventName('platform.state.updated');
    assert.equal(type, EVENTS.PLATFORM_STATE_UPDATED);
    assert.equal(EVENT_NAMESPACE[type], NAMESPACES.SYSTEM);
    assert.ok(Object.values(EVENTS).includes(type));
  });

  it('registers GrowthBridge website integration events as dashboard events', () => {
    const websiteEventTypes = [
      'article.created',
      'article.updated',
      'article.published',
      'article.deleted',
      'contact.submitted',
      'comment.created',
      'project.created',
      'project.updated',
      'project.deleted',
      'service.created',
      'service.updated',
      'blog.created',
      'blog.published',
      'application.created',
      'application.updated',
      'partnership.requested',
      'talent.profile.created',
      'testimonial.created',
      'settings.updated',
    ];

    for (const eventType of websiteEventTypes) {
      const type = canonicalEventName(`website.integration.${eventType}`);
      assert.ok(Object.values(EVENTS).includes(type), `missing event: ${type}`);
      assert.equal(EVENT_NAMESPACE[type], NAMESPACES.DASHBOARD, `missing dashboard route: ${type}`);
    }
  });

  it('accepts the exact GrowthBridge blog.created ingress event', () => {
    const type = canonicalEventName('website.integration.blog.created');
    assert.equal(type, EVENTS.WEBSITE_INTEGRATION_BLOG_CREATED);
    assert.equal(EVENT_NAMESPACE[type], NAMESPACES.DASHBOARD);
  });
});
