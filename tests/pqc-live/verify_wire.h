/* SPDX-License-Identifier: MPL-2.0 */
#ifndef UA_TEST_PQC_VERIFY_WIRE_H_
#define UA_TEST_PQC_VERIFY_WIRE_H_

#include <open62541/plugin/securitypolicy_pqc.h>

UA_UInt32 assertPqcIssueWire(const UA_ByteString *wire, UA_Boolean response,
                             const UA_PqcApplicationBinding *sender,
                             const UA_PqcApplicationBinding *recipient);
UA_UInt32 assertPqcRenewWire(const UA_ByteString *wire, const UA_ByteString *issueWire,
                            UA_Boolean response, UA_UInt32 expectedChannelId,
                            UA_UInt32 expectedSequence,
                            const UA_PqcApplicationBinding *sender);

#endif
