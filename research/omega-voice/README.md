# Voice Factory: source bank only, not for installation
Python 3.12. Run inside this directory. Ukrainian first, Russian second. English and German are left untouched. Use your own recordings or locally installed voices that you have permission to use.

    python3.12 voice.py script uk
    python3.12 voice.py build uk own.zip --src clips
    python3.12 voice.py verify uk own.zip
    python3.12 -m unittest discover -v

Use one mono PCM16 WAV per key, e.g. clips/left_200m.wav. Each language has 8 standalone prompts and 54 fully spoken distance+turn variants, not simulated device fragments. The labels and timings are editorial, not recovered firmware commands. Different locales have identical filenames, so keep them separately. 0.1–30 s per file, common 8000–96000 Hz. The authored format and limits do not specify Siemens requirements. Preserve the printed ZIP SHA256 externally; internal hashes are for corruption, not authentication.

Optional local generation (no cloud service):

    python3.12 -m pip install espeakng-loader==0.2.4
    python3.12 voice.py tts uk uk-source.zip --engine loader
    python3.12 voice.py tts ru ru-source.zip --engine loader

Alternative external engines: --engine espeak-ng (CLI) or --engine say (macOS with Lesya/Milena); these two are not exercised by the Python tests. Byte determinism concerns fixed WAV inputs on the same toolchain, not repeated synthesis. Human review of pronunciation and licensing is needed before reuse. No native IDs, LANGDATA writer, decoder verification, radio muting, or actual guidance triggers are claimed. Do not load these ZIPs into the radio.

## Optional Dialogic OKI hypothesis
    python3.12 oki_lab.py left_200m.wav left_200m.voxlab

Requires FFmpeg with adpcm_ima_oki. Resamples to mono 17640 Hz, encodes high nibble first and zero-input-aligns to 8 samples. Raw output omits any runtime prefix. Independent decoding explicitly selects FFmpeg Dialogic, not auto-detection from the tag. Rejects low-SNR roundtrips (<10 dB) and oversized input. This does not prove stock predictor, packet state, phrase ordering or audio playback. Never install. The initial sum of separately truncated step fractions caused DC drift; a single shift after multiplying (2*mag+1)*step matches the FFmpeg hypothesis much better.
