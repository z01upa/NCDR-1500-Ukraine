# POLYGLOT source-to-token codec

Run with Python 3.12. No external resampling or decoder dependency. FFmpeg is used only for the optional byte-for-byte reference decoder test. Input is user-owned, speech-ready PCM16 WAV at 8–96 kHz, mono or stereo; use matching levels and silence trimming before conversion.

    python3.12 -B polycodec.py encode left.wav left.voxlab
    python3.12 -B polycodec.py verify left.wav left.voxlab
    python3.12 -B -m unittest discover -v

A language-neutral bank takes a manifest like {"language":"sv-SE","clips":["left","right"]} alongside left.wav and right.wav:

    python3.12 -B polycodec.py bank bank.json bank.zip

Integer-phase interval averaging for downsampling and linear interpolation for upsampling preserve deterministic audio bytes, but are not a high-order anti-aliasing filter; pre-band-limit wideband material if preservation matters. The audio quality gate tests source peak/RMS/clips and decoded clipping/SNR against the resampled input. It cannot check spoken accuracy, variant compatibility or audibility on the receiver. Nominal duration excludes <=7 alignment frames. No package framing, language activation or Siemens predictor is claimed. Never install.
