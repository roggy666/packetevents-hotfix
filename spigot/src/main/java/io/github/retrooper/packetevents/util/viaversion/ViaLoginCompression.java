/*
 * This file is part of packetevents - https://github.com/retrooper/packetevents
 * Copyright (C) 2026 retrooper and contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package io.github.retrooper.packetevents.util.viaversion;

import com.github.retrooper.packetevents.util.reflection.Reflection;
import com.viaversion.viaversion.api.Via;
import com.viaversion.viaversion.api.connection.UserConnection;
import com.viaversion.viaversion.api.platform.ViaChannelHandler;
import com.viaversion.viaversion.api.protocol.Protocol;
import com.viaversion.viaversion.api.protocol.packet.State;
import io.netty.buffer.ByteBuf;
import io.netty.channel.Channel;
import io.netty.handler.codec.DecoderException;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.lang.reflect.Method;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/**
 * Since 26.4 the server enables compression only after the login, while older clients expect it
 * right after the compression packet. ViaBackwards bridges that gap by holding back the server's
 * threshold and framing the login success for it itself, and by reading the client's login
 * acknowledgement in the compressed format. The client-versioned handlers sitting outside of
 * ViaVersion see those frames, this reads and writes them with the same threshold.
 */
@NullMarked
public final class ViaLoginCompression {

    private static final int MAX_DECOMPRESSED_SIZE = 8 * 1024 * 1024;

    private static final @Nullable Class<?> PROTOCOL_CLASS = Reflection.getClassByNameWithoutException(
            "com.viaversion.viabackwards.protocol.v26_4to26_3.Protocol26_4To26_3");
    private static final @Nullable Method STORABLES = storablesMethod();
    private static @Nullable Method compressionThreshold;
    private static @Nullable Method compressedLoginAcknowledgement;

    private final int threshold;

    private ViaLoginCompression(int threshold) {
        this.threshold = threshold;
    }

    /**
     * @param clientbound whether this is for packets sent to the client or for packets from the client.
     *                    Only the client's login acknowledgement is framed, which ViaBackwards flags until
     *                    it read it. Packets to the client are framed from the compression packet on, the
     *                    caller checks its own state and skips the compression packet itself.
     * @return the compression ViaBackwards applies to this connection, or null if it doesn't
     */
    @SuppressWarnings({"unchecked", "rawtypes"})
    public static @Nullable ViaLoginCompression get(Channel channel, boolean clientbound) {
        if (PROTOCOL_CLASS == null || STORABLES == null) {
            return null;
        }
        Object viaHandler = channel.pipeline().get(clientbound
                ? Via.getManager().getInjector().getEncoderName()
                : Via.getManager().getInjector().getDecoderName());
        if (!(viaHandler instanceof ViaChannelHandler)) {
            return null;
        }
        UserConnection connection = ((ViaChannelHandler) viaHandler).connection();
        if (connection.isClientSide()
                || !clientbound && connection.getProtocolInfo().getClientState() != State.LOGIN
                || !connection.getProtocolInfo().getPipeline().contains((Class) PROTOCOL_CLASS)) {
            return null;
        }
        try {
            Protocol<?, ?, ?, ?> protocol = Via.getManager().getProtocolManager().getProtocol((Class) PROTOCOL_CLASS);
            if (protocol == null) {
                return null;
            }
            Object storables = STORABLES.invoke(connection, protocol);
            if (compressionThreshold == null) {
                compressionThreshold = storables.getClass().getMethod("compressionThreshold");
                compressedLoginAcknowledgement = storables.getClass().getMethod("compressedLoginAcknowledgement");
            }
            int threshold = (int) compressionThreshold.invoke(storables);
            if (threshold < 0) {
                return null;
            }
            if (!clientbound && !(boolean) compressedLoginAcknowledgement.invoke(storables)) {
                return null;
            }
            return new ViaLoginCompression(threshold);
        } catch (ReflectiveOperationException exception) {
            return null;
        }
    }

    /**
     * Compresses the given packet in place.
     */
    public void compress(ByteBuf buffer) {
        int length = buffer.readableBytes();
        byte[] data = new byte[length];
        buffer.readBytes(data);
        buffer.clear();
        if (length < this.threshold) {
            writeVarInt(buffer, 0);
            buffer.writeBytes(data);
            return;
        }

        writeVarInt(buffer, length);
        Deflater deflater = new Deflater();
        try {
            deflater.setInput(data);
            deflater.finish();
            byte[] chunk = new byte[8192];
            while (!deflater.finished()) {
                buffer.writeBytes(chunk, 0, deflater.deflate(chunk));
            }
        } finally {
            deflater.end();
        }
    }

    /**
     * Decompresses the given packet in place.
     */
    public void decompress(ByteBuf buffer) {
        int length = readVarInt(buffer);
        if (length == 0) {
            buffer.discardReadBytes();
            return;
        }
        if (length > MAX_DECOMPRESSED_SIZE) {
            throw new DecoderException("Badly compressed packet - size of " + length + " is larger than protocol maximum of " + MAX_DECOMPRESSED_SIZE);
        }

        byte[] compressed = new byte[buffer.readableBytes()];
        buffer.readBytes(compressed);
        byte[] data = new byte[length];
        Inflater inflater = new Inflater();
        try {
            inflater.setInput(compressed);
            int inflated = inflater.inflate(data);
            if (inflated != length || !inflater.finished()) {
                throw new DecoderException("Badly compressed packet - actual length of uncompressed payload " + inflated + " does not match declared size " + length);
            }
        } catch (DataFormatException exception) {
            throw new DecoderException("Badly compressed packet", exception);
        } finally {
            inflater.end();
        }
        buffer.clear();
        buffer.writeBytes(data);
    }

    private static void writeVarInt(ByteBuf buffer, int value) {
        while ((value & ~0x7F) != 0) {
            buffer.writeByte((value & 0x7F) | 0x80);
            value >>>= 7;
        }
        buffer.writeByte(value);
    }

    private static int readVarInt(ByteBuf buffer) {
        int value = 0;
        for (int shift = 0; shift < 35; shift += 7) {
            byte read = buffer.readByte();
            value |= (read & 0x7F) << shift;
            if ((read & 0x80) == 0) {
                return value;
            }
        }
        throw new DecoderException("VarInt too big");
    }

    private static @Nullable Method storablesMethod() {
        try {
            return UserConnection.class.getMethod("storables", Protocol.class);
        } catch (NoSuchMethodException exception) {
            return null;
        }
    }
}
