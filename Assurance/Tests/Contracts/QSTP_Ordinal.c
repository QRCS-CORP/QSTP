/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

/*!
 * \file QSTP_Ordinal.c
 * \brief Prove successful receive contracts with symbolic metadata under profile 03.
 * \details Run extract.py from the repository root before checking the disposable
 * copy. The includes preserve current packet fields, enums, selected widths and the
 * two unmodified function definitions. Only receive-relevant state is projected.
 * There is no transport, clock, key material or primitive implementation.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*! \def QSTP_EXPORT_API
 * \brief Omit library export decoration in the proof translation unit.
 */
#define QSTP_EXPORT_API

/*! \def QSTP_ASSERT
 * \brief Retain the expression without the optional debug reporting path.
 * \param condition A non-null precondition satisfied by the adapter's local objects.
 */
#define QSTP_ASSERT(condition) ((void)(condition))

#include "qstp_ordinal_types.inc"

/*! \struct qstp_cipher_state
 * \brief Opaque receiver handle for typed, side-effect-free external contracts.
 */
typedef struct qstp_cipher_state
{
	uint8_t marker; /*!< Uninterpreted storage. No cipher operation consumes it. */
} qstp_cipher_state;

/*! \struct qstp_connection_state
 * \brief Projection of the three fields referenced by the selected functions.
 */
typedef struct qstp_connection_state
{
	qstp_cipher_state rxcpr; /*!< Borrowed by the abstract transform. */
	uint64_t rxseq; /*!< Receive ordinal owned by the single caller. */
	qstp_flags exflag; /*!< Local exchange phase. */
} qstp_connection_state;

/*!
 * \brief Represent a packet admitted by the caller's time policy.
 * \param packet Borrowed metadata, unchanged.
 * \return True under the time-admission assumption.
 */
static bool qstp_packet_time_valid(const qstp_network_packet* packet)
{
	(void)packet;

	return true;
}

/*!
 * \brief Abstract serialization without modeling bytes.
 * \param packet Borrowed packet metadata.
 * \param header Borrowed 21-byte workspace. Contents have no control-flow effect.
 */
static void qstp_packet_header_serialize(const qstp_network_packet* packet, uint8_t* header)
{
	(void)packet;
	(void)header;
}

/*!
 * \brief Abstract the association of a header with the receiver.
 * \param ctx Borrowed opaque receiver handle.
 * \param data Borrowed serialized header.
 * \param length Header byte count.
 */
static void qstp_cipher_set_associated(qstp_cipher_state* ctx, const uint8_t* data, size_t length)
{
	(void)ctx;
	(void)data;
	(void)length;
}

/*!
 * \brief Model the boolean completion of a successful transform only.
 * \param ctx Borrowed opaque receiver handle.
 * \param output Caller-owned workspace of at least length bytes.
 * \param input Borrowed payload storage with room for length bytes and a 32-byte tag.
 * \param length Plaintext byte count.
 * \return True by assumption. No bytes are consumed or produced.
 */
static bool qstp_cipher_transform(qstp_cipher_state* ctx, uint8_t* output, const uint8_t* input, size_t length)
{
	(void)ctx;
	(void)output;
	(void)input;
	(void)length;

	return true;
}

#include "qstp_ordinal_functions.inc"

/*!
 * \brief Check the two positions in each direction of the profile 03 exchange.
 * \param stage Low two bits select the expected handshake operation.
 * \param flag Symbolic one-byte packet category.
 * \param length Symbolic payload byte count.
 * \param ordinal Symbolic incoming ordinal.
 * \note All state is local. The caller's expected sequence is the current counter.
 */
static void ordinal_header_contract(uint8_t stage, uint8_t flag, uint32_t length, uint64_t ordinal)
{
	qstp_connection_state state = { 0 };
	qstp_network_packet packet = { 0 };
	qstp_errors status;
	qstp_flags expected;
	uint32_t width;
	uint64_t before;

	if ((stage & 2U) == 0U)
	{
		before = 0U;

		if ((stage & 1U) == 0U)
		{
			expected = qstp_flag_connect_request;
			width = 58U;
		}
		else
		{
			expected = qstp_flag_connect_response;
			width = 6227U;
		}
	}
	else
	{
		before = 1U;

		if ((stage & 1U) == 0U)
		{
			expected = qstp_flag_exchange_request;
			width = 1568U;
		}
		else
		{
			expected = qstp_flag_exchange_response;
			width = 32U;
		}
	}

	state.rxseq = before;
	packet.flag = flag;
	packet.msglen = length;
	packet.sequence = ordinal;
	status = qstp_header_validate(&state, &packet, expected, before, width);

	if (flag == (uint8_t)expected && length == width && ordinal == before)
	{
		__CPROVER_assert(status == qstp_error_none, "QSTP_HEADER_ADMIT");
	}

	if (status == qstp_error_none)
	{
		__CPROVER_assert(flag == (uint8_t)expected && length == width && ordinal == before, "QSTP_HEADER_FIELDS");
		__CPROVER_assert(state.rxseq == before + 1U && state.rxseq > before, "QSTP_HEADER_STEP");
	}
}

/*!
 * \brief Relate accepted ordinals and byte counts to a continuous receiver prefix.
 * \param prefix Symbolic prior counter, at least two on the established path.
 * \param prior Symbolic committed ordinal at or below the prior receive prefix.
 * \param flag Symbolic one-byte packet category.
 * \param length Symbolic payload byte count including the authentication tag.
 * \param ordinal Symbolic incoming ordinal.
 * \note Storage is private to this invocation. No payload data or cipher behavior
 * is checked. Monotonicity excludes rollback and reinitialization.
 */
static void ordinal_record_contract(uint64_t prefix, uint64_t prior, uint8_t flag, uint32_t length, uint64_t ordinal)
{
	qstp_connection_state state = { 0 };
	qstp_network_packet packet = { 0 };
	uint8_t input[QSTP_PACKET_MESSAGE_MAX];
	uint8_t output[QSTP_PACKET_MESSAGE_MAX - QSTP_MACTAG_SIZE];
	qstp_errors status;
	size_t written;

	if (prefix >= 2U)
	{
		state.exflag = qstp_flag_session_established;
		state.rxseq = prefix;
		packet.pmessage = input;
		packet.flag = flag;
		packet.msglen = length;
		packet.sequence = ordinal;
		written = 0U;
		status = qstp_decrypt_packet(&state, output, &written, &packet);

		if (flag == qstp_flag_encrypted_message && length >= 33U && length <= 65536U &&
			prefix < UINT64_MAX && ordinal == prefix + 1U)
		{
			__CPROVER_assert(status == qstp_error_none, "QSTP_RECORD_ADMIT");
		}

		if (status == qstp_error_none)
		{
			__CPROVER_assert(flag == qstp_flag_encrypted_message && written >= 1U && written <= 65504U &&
				written + 32U == length, "QSTP_RECORD_FIELDS");
			__CPROVER_assert(prefix < UINT64_MAX && state.rxseq == prefix + 1U &&
				state.rxseq == ordinal && ordinal > prefix, "QSTP_RECORD_STEP");

			if (prior <= prefix)
			{
				__CPROVER_assert(ordinal > prior, "QSTP_RECORD_UNIQUE");
			}
		}
	}
}

/*!
 * \brief CBMC entry point for the two independent, loop-free positive contracts.
 * \param stage Arbitrary handshake stage selector.
 * \param flag Arbitrary header flag value.
 * \param length Arbitrary payload byte count.
 * \param ordinal Arbitrary packet ordinal.
 * \param prefix Arbitrary previous receive counter.
 * \param prior Arbitrary earlier ordinal.
 * \note The two calls use disjoint local state. There are no global constraints
 * or solver assumptions. Admitted header and record inputs must succeed.
 */
void qstp_ordinal_contract(uint8_t stage, uint8_t flag, uint32_t length, uint64_t ordinal, uint64_t prefix, uint64_t prior)
{
	ordinal_header_contract(stage, flag, length, ordinal);
	ordinal_record_contract(prefix, prior, flag, length, ordinal);
}
