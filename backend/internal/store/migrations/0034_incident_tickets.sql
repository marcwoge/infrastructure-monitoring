-- SPDX-License-Identifier: AGPL-3.0-only

-- Ticket channels open one ticket per incident in a helpdesk (Zammad, GLPI), add later alerts as notes and close the
-- ticket on the all-clear.
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_type_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_type_check
    CHECK (type IN ('email', 'telegram', 'ntfy', 'webhook', 'ticket'));

-- The ticket of an incident on a ticket channel. The row is claimed (claimed_at) before the ticket is opened, so
-- several instances open only one ticket per incident; ticket_id stays '' until the helpdesk answered. A claim
-- whose ticket was not opened (helpdesk unreachable, instance stopped) may be taken over after a few minutes; the
-- next attempt first looks for a ticket with the reference (ref) of the earlier one, so a lost answer does not open
-- a second ticket.
CREATE TABLE incident_tickets (
    incident_id      BIGINT      NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    channel_id       BIGINT      NOT NULL REFERENCES notification_channels (id) ON DELETE CASCADE,
    -- the helpdesk (hash of system and URL) the ticket lives on: once the channel points elsewhere, the ID means
    -- another ticket and is not used again
    target           TEXT        NOT NULL,
    -- sent with the new ticket (Zammad: tag, GLPI: external ID)
    ref              TEXT        NOT NULL,
    ticket_id        TEXT        NOT NULL DEFAULT '',
    -- the number people see in the helpdesk (Zammad: ticket number; GLPI: the ID)
    ticket_number    TEXT        NOT NULL DEFAULT '',
    claimed_at       TIMESTAMPTZ NOT NULL,
    -- attempts to open the ticket after the first one (a resolved incident gives up looking after a while)
    attempts         INT         NOT NULL DEFAULT 0,
    opened_at        TIMESTAMPTZ,
    -- when Ironwatch closed the ticket (all-clear); a later alert of the incident reopens it
    closed_at        TIMESTAMPTZ,
    -- notes and the all-clear not yet written to the ticket (it is still being opened, or the helpdesk failed):
    -- [{"kind": "note"|"resolve", "message": {...}, "attempts": n}], written in this order
    pending          JSONB       NOT NULL DEFAULT '[]',
    pending_retry_at TIMESTAMPTZ,
    PRIMARY KEY (incident_id, channel_id)
);
CREATE INDEX incident_tickets_channel ON incident_tickets (channel_id);
CREATE INDEX incident_tickets_pending ON incident_tickets (pending_retry_at) WHERE pending <> '[]';
