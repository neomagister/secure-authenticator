/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import com.yubico.yubikit.core.application.CommandState;
import org.junit.Test;
import static org.junit.Assert.*;

public class SecurityKeyFlowTest {
    @Test public void acceptsOnlyOneDeviceAndOneResultAtATime() {
        SecurityKeyFlow.Session session = new SecurityKeyFlow.Session();
        CommandState command = session.begin();
        assertNotNull(command);
        assertNull(session.begin());
        assertTrue(session.finish(command));
        assertFalse(session.finish(command));
    }

    @Test public void cancellingSignalsTheKeyAndRejectsLateResponses() {
        SecurityKeyFlow.Session session = new SecurityKeyFlow.Session();
        CommandState command = session.begin();
        session.cancel();
        assertTrue(command.waitForCancel(0));
        assertFalse(session.finish(command));
        assertFalse(session.busy());
    }

    @Test public void staleCallbackCannotFinishASubsequentRequest() {
        SecurityKeyFlow.Session session = new SecurityKeyFlow.Session();
        CommandState stale = session.begin();
        assertTrue(session.finish(stale));
        CommandState current = session.begin();
        assertFalse(session.finish(stale));
        assertTrue(session.busy());
        assertTrue(session.finish(current));
    }
}
