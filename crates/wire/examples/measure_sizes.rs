//! Measure overlay encode sizes used to fit one ForwardCell in one Nym RegularPacket.

use core_crypto::RendezvousToken;
use wire::{
    ControlFrame, DataFlags, DataFrame, FecParityFrame, FixedWireFrame, RelayMessage, SackBitmap,
    SessionFrame, SurbCreditHeader, FIXED_FRAME_SIZE, MAX_DATA_PAYLOAD_SIZE,
    MAX_SERIALIZED_SESSION_FRAME,
};

fn max_credit() -> SurbCreditHeader {
    SurbCreditHeader {
        path_id: u16::MAX,
        remaining_surbs: u16::MAX,
        requested_replenish: u16::MAX,
        credit_seq: u32::MAX,
    }
}

fn data_frame(payload_len: usize) -> SessionFrame {
    SessionFrame::Data(DataFrame {
        stream_id: u32::MAX,
        seq: u64::MAX,
        ack_base: u64::MAX,
        sack_bitmap: SackBitmap::from_words([u64::MAX, u64::MAX]),
        surb_credit: max_credit(),
        flags: DataFlags::SYN
            .union(DataFlags::FIN)
            .union(DataFlags::ACK_NOW)
            .union(DataFlags::HEDGED),
        payload: vec![0x5A; payload_len],
    })
}

fn fec_frame(payload_len: usize) -> Result<SessionFrame, String> {
    let payload = vec![0xABu8; payload_len];
    let members: Vec<(DataFlags, &[u8])> = (0..16)
        .map(|_| (DataFlags::FIN, payload.as_slice()))
        .collect();
    let parity = FecParityFrame::from_frames(u32::MAX, u64::MAX - 32, max_credit(), &members)
        .map_err(|e| e.to_string())?;
    Ok(SessionFrame::Control(ControlFrame::FecParity(parity)))
}

fn fits(frame: &SessionFrame) -> bool {
    match postcard::to_stdvec(frame) {
        Ok(bytes) => bytes.len() <= MAX_SERIALIZED_SESSION_FRAME,
        Err(_) => false,
    }
}

fn max_fit(mut make: impl FnMut(usize) -> Option<SessionFrame>) -> usize {
    let mut lo = 0usize;
    let mut hi = MAX_SERIALIZED_SESSION_FRAME;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        match make(mid) {
            Some(frame) if fits(&frame) => lo = mid,
            _ => hi = mid - 1,
        }
    }
    lo
}

fn main() {
    let token = RendezvousToken::from_bytes([0x11; 32]);
    let mut raw = [0u8; FIXED_FRAME_SIZE];
    raw[0] = 1;
    raw[1] = 1;
    let frame = match FixedWireFrame::from_bytes(&raw) {
        Ok(frame) => frame,
        Err(err) => {
            eprintln!("fixed frame: {err}");
            std::process::exit(1);
        }
    };
    let encoded = match (RelayMessage::ForwardCell { token, frame }).encode() {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("encode ForwardCell: {err}");
            std::process::exit(1);
        }
    };

    let max_data = max_fit(|n| Some(data_frame(n)));
    match fec_frame(16) {
        Ok(frame) => match postcard::to_stdvec(&frame) {
            Ok(bytes) => println!("fec16_payload16_len={}", bytes.len()),
            Err(err) => println!("fec16_encode_err={err}"),
        },
        Err(err) => println!("fec16_build_err={err}"),
    }
    let max_fec = max_fit(|n| fec_frame(n).ok());

    println!("FIXED_FRAME_SIZE={FIXED_FRAME_SIZE}");
    println!("MAX_DATA_PAYLOAD_SIZE={MAX_DATA_PAYLOAD_SIZE}");
    println!("MAX_SERIALIZED_SESSION_FRAME={MAX_SERIALIZED_SESSION_FRAME}");
    println!("ForwardCell_encode_len={}", encoded.len());
    println!("peer_to_relay_payload_len={}", 2 + encoded.len());
    println!("max_data_payload_fit={max_data}");
    println!("max_fec16_payload_fit={max_fec}");
}
