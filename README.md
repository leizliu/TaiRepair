# TaiRepair
# Runtime Environment

This project depends on the following software and libraries. To ensure that the project compiles and runs correctly and that the experimental results can be reproduced, we recommend using the exact versions listed below.

## Dependencies

| Software or Library | Version | Purpose |
| --- | --- | --- |
| NetworkX | 3.1 | Graph and network topology processing |
| NumPy | 1.24.4 | Numerical computing and array processing |
| GF-Complete | 1.03 | Galois field arithmetic for erasure coding |
| Jerasure | 2.0 | Erasure coding and decoding |
| BF-SDE | 9.2.0 | P4 program development, compilation, and execution |

## Installing Python Dependencies

NetworkX and NumPy can be installed using pip:

```bash
python -m pip install networkx==3.1 numpy==1.24.4
```

Alternatively, create a `requirements.txt` file in the project root directory with the following content:

```text
networkx==3.1
numpy==1.24.4
```

Then run:

```bash
python -m pip install -r requirements.txt
```

We recommend installing the dependencies in a dedicated virtual environment to avoid version conflicts with other Python projects.

## Jerasure and GF-Complete Setup

This project uses **Jerasure 2.0** and **GF-Complete 1.03**. Jerasure is a C library for erasure coding, while GF-Complete provides Galois field arithmetic. Neither library is installed by the pip commands above. Both must be built and installed separately according to the instructions provided with their release packages.

Since Jerasure 2.0 depends on GF-Complete, install GF-Complete 1.03 before building Jerasure. Before compiling the project, ensure that:

- GF-Complete 1.03 and Jerasure 2.0 are installed correctly;
- The compiler can locate the header files for both libraries;
- The linker can locate both libraries and their dependencies;
- The header and library search paths are configured correctly, if necessary.

## BF-SDE Setup

This project uses **BF-SDE 9.2.0** as the P4 development environment. BF-SDE must be installed separately and is not a Python dependency.

After installation, configure the relevant environment variables according to your installation paths. For example:

```bash
export SDE=/path/to/bf-sde-9.2.0
export SDE_INSTALL=$SDE/install
```

The paths above are examples only. Replace them with the actual paths on your system. You can check the environment variables with the following commands:

```bash
echo $SDE
echo $SDE_INSTALL
```

BF-SDE has specific requirements for the operating system and runtime platform. Refer to the official documentation for version 9.2.0 for detailed installation and configuration instructions.
